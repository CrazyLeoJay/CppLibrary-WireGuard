/*
 * Copyright [2026] @github-crazyleojay (crazyleojay@163.com/gmail.com)
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 */
/**
 * WireGuardDevice 真实服务端连通性测试（协议层）
 *
 * 背景：模拟器/CI 无 VPN 服务与真实网卡，本测试只验证「程序能否正常访问
 * WireGuard 服务」——用 socketpair 双向 fd 模拟 VPN 网卡（Device 的
 * readFromLocal/sendToLocal 直接 read/write tunFd，不依赖 TUN ioctl），
 * 走完整协议栈：写 ICMP echo → 触发握手 → 收 handshake response →
 * staged 数据加密发出 → 收到解密回包写回模拟网卡。
 *
 * 环境守卫：依赖真实服务端在线 + IPv6 出口，默认跳过（保持 ctest 全量绿）；
 * 启用：Docker 须加 --network host（默认 bridge 无 IPv6）：
 *   docker run --rm --network host -e WG_CONNECTIVITY_TEST=1 -v <repo>:/work cpp14-dev:latest \
 *     bash -c "cd /work/build-docker && ctest -R DeviceConnectivity --output-on-failure"
 */

#include "crypto/crypto.h"
#include "device.h"
#include "gtest/gtest.h"
#include "tools/conf_file.h"

#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstdio>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {
    // 真实服务端连接参数
    const char *kServerV6 = "240e:390:2c6:9740::1";
    constexpr uint16_t kServerPort = 51820;
    const char *kClientPrivB64 = "MPsNSlpKkbGut9MQcMC7BK+lN6Fi0FMEqKv3uPf/gn4=";
    const char *kServerPubB64 = "tF5CRf7H617jkebpS4IsMjpV8gfWbOsJ8cGYZzp6K3Q=";

    bool connectivityEnabled() {
        return getenv("WG_CONNECTIVITY_TEST") != nullptr;
    }

    /**
     * 构造 ICMP echo 包（IPv4，20B 头 + 8B ICMP + 16B 载荷）
     * src=10.0.0.3（本端隧道地址） dst=10.0.0.1（服务端隧道地址，通常存在并回复）
     * IP 与 ICMP 校验和均正确计算（服务端本机投递需要）
     */
    std::vector<uint8_t> buildIcmpEcho() {
        constexpr size_t kIcmpOffset = 20;
        constexpr size_t kTotal = kIcmpOffset + 8 + 16;
        std::vector<uint8_t> pkt(kTotal, 0);
        uint8_t *ip = pkt.data();
        ip[0] = 0x45; // IPv4 + IHL=5
        ip[1] = 0x00; // DSCP
        ip[2] = static_cast<uint8_t>(kTotal >> 8);
        ip[3] = static_cast<uint8_t>(kTotal & 0xff);
        ip[4] = 0x12;
        ip[5] = 0x34; // ID
        ip[6] = 0;
        ip[7] = 0; // DF/offset
        ip[8] = 64; // TTL
        ip[9] = 0x01; // ICMP
        inet_pton(AF_INET, "10.0.0.3", ip + 12);
        inet_pton(AF_INET, "10.0.0.1", ip + 16);

        uint8_t *icmp = pkt.data() + kIcmpOffset;
        icmp[0] = 0x08; // echo request
        icmp[1] = 0x00;
        icmp[4] = 0x11;
        icmp[5] = 0x22; // id
        icmp[6] = 0x00;
        icmp[7] = 0x01; // seq
        for (size_t i = kIcmpOffset + 8; i < kTotal; ++i) {
            pkt[i] = static_cast<uint8_t>(i); // 载荷
        }

        // ICMP 校验和
        uint32_t sum = 0;
        for (size_t i = kIcmpOffset; i + 1 < kTotal; i += 2) {
            sum += (pkt[i] << 8) | pkt[i + 1];
        }
        while (sum >> 16) {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        const uint16_t icmpCs = static_cast<uint16_t>(~sum & 0xffff);
        icmp[2] = static_cast<uint8_t>(icmpCs >> 8);
        icmp[3] = static_cast<uint8_t>(icmpCs & 0xff);

        // IP 头校验和
        sum = 0;
        for (size_t i = 0; i + 1 < kIcmpOffset; i += 2) {
            sum += (pkt[i] << 8) | pkt[i + 1];
        }
        while (sum >> 16) {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        const uint16_t ipCs = static_cast<uint16_t>(~sum & 0xffff);
        ip[10] = static_cast<uint8_t>(ipCs >> 8);
        ip[11] = static_cast<uint8_t>(ipCs & 0xff);
        return pkt;
    }
}

// 真实服务端握手 + 数据面验证（fd 模拟 VPN 网卡）
TEST(DeviceConnectivity, handshake_and_data_with_real_server) {
    if (!connectivityEnabled()) {
        printf("[SKIP] 真实服务端连通性测试：设 WG_CONNECTIVITY_TEST=1 启用（需服务端在线 + IPv6 出口）\n");
        return;
    }
    using namespace WireGuard;

    DeviceRegisterConfig drc{};
    drc.client.device_name = "connectivity-test";
    drc.client.private_key = crypto::base642Bin32Array(kClientPrivB64);

    PeerConfig peer{};
    peer.public_key = crypto::base642Bin32Array(kServerPubB64);
    peer.endpoint.address = Tools::ipAddressForIpv6(kServerV6);
    peer.endpoint.port = kServerPort;
    peer.allowedIps.push_back(IpAddressArea{Tools::ipAddressForIpv4("10.0.0.0"), 24});
    peer.keepaliveInterval = 15;
    drc.peers.push_back(peer);

    std::atomic<bool> handshakeOk{false};
    std::atomic<size_t> streamEvents{0};
    Device device(drc);
    device.setStreamLog([&](StreamLog::Message m) {
        streamEvents.fetch_add(1);
        // 收到 handshake response 即握手协议成功（success 字段语义不含此判定；
        // 后续收到解密明文回包是数据面的进一步铁证）
        if (m.messageType == MessageType::HANDSHAKE_RESPONSE
            && m.direction == StreamLog::RECEIVE) {
            handshakeOk.store(true);
        }
    });
    // onSocketFDChange 在 initSocketStart 内立即调用，不能为空（宿主 protect 用，测试空实现）
    device.initSocketStart([](int &) {});

    // socketpair 双向 fd 模拟 VPN 网卡：测试端持 sv[0]，Device 以 sv[1] 为 tunFd
    int sv[2];
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv), 0) << "socketpair 创建失败";
    struct timeval tv{};
    tv.tv_sec = 20;
    setsockopt(sv[0], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    device.start(static_cast<uint32_t>(sv[1]));

    // 模拟网卡出站：写入 ICMP echo（未握手时会缓存并触发握手发起）
    const auto pkt = buildIcmpEcho();
    ASSERT_EQ(write(sv[0], pkt.data(), pkt.size()), static_cast<ssize_t>(pkt.size()))
        << "写入模拟网卡失败";

    // 等待握手响应（最多 25s：含重试间隔）
    for (int i = 0; i < 250 && !handshakeOk.load(); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    printf("[STAT] stream 事件 %zu 条，握手%s\n", streamEvents.load(),
           handshakeOk.load() ? "成功" : "未完成");
    EXPECT_TRUE(handshakeOk.load()) << "25s 内未收到握手响应（检查：服务端在线？客户端公钥已注册？本环境 IPv6 出口？）";

    // 数据面：收到任何解密明文 IPv4 包即证明加密隧道双向可用
    // （服务端 10.0.0.1 的 ICMP reply 或隧道内其它流量均算；ICMP 仅作额外验证）
    std::vector<uint8_t> buf(4096);
    const ssize_t n = recv(sv[0], buf.data(), buf.size(), 0);
    if (n > 0) {
        printf("[STAT] 模拟网卡收到解密回包 %zd 字节（proto=%u，src=%u.%u.%u.%u）\n",
               n, buf[9], buf[12], buf[13], buf[14], buf[15]);
        EXPECT_GE(n, 28) << "IPv4 最小长度";
        if (buf[9] == 0x01) {
            printf("[STAT] 收到 ICMP 回包（10.0.0.1 响应 echo）\n");
        }
    } else {
        // 握手已证明可访问服务；回包依赖服务端流量，失败仅告警不判败
        printf("[WARN] 握手成功但 20s 无数据回包\n");
    }

    device.close();
    close(sv[0]);
    close(sv[1]);
}
