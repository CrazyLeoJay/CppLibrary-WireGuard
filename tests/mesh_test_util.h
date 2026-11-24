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
 * 组网测试共享工具（同进程多个 Device 互为对端）
 *
 * - FakeTun：socketpair 双向 fd 模拟 VPN 网卡（Device 的 readFromLocal/sendToLocal
 *   直接 read/write tunFd，不依赖 TUN ioctl）
 * - 构包/收包：ICMP echo、UDP 报文、poll 等待接收
 * - MeshEnv：Hub-and-Spoke 三设备组网环境（Suite 级一次建网，多用例复用）
 *
 * 拓扑：
 *
 *   ClientA(10.0.0.2) ──┐                       ┌── ClientB(10.0.0.3)
 *                       │  UDP 127.0.0.1:port   │
 *                       └──> Server(10.0.0.1) <──┘
 *
 * - Server：监听固定端口（可用 WG_MESH_SERVER_PORT 覆盖），两个 Peer 均无
 *   Endpoint（纯被动服务端），AllowedIPs 精确 /32 指向两个客户端；
 *   对端的真实地址由握手包漫游学习（handleInitiation → updateEndpoint）。
 * - ClientA/B：Peer 指向 Server 端点，AllowedIPs 10.0.0.0/24。
 * - Server tun 的"内核"由 ServerKernel 模拟：解密后的包从 tun 交付后，
 *   目的地址是本机(10.0.0.1)则按本机投递构造 ICMP reply 回注；
 *   其余按 AllowedIPs 路由（全指向 tun）原样回注转发给另一个客户端。
 */

#ifndef WG_TESTS_MESH_TEST_UTIL_H
#define WG_TESTS_MESH_TEST_UTIL_H

#include "crypto/crypto.h"
#include "device.h"
#include "gtest/gtest.h"
#include "tools/conf_file.h"

#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <poll.h>
#include <sstream>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace wg_mesh_test {
    using namespace WireGuard;

    // ---- 拓扑常量（constexpr：头文件内定义，各编译单元独立，不产生重复定义） ----
    constexpr const char *kServerTunIp = "10.0.0.1";
    constexpr const char *kClientATunIp = "10.0.0.2";
    constexpr const char *kClientBTunIp = "10.0.0.3";
    constexpr uint16_t kDefaultServerPort = 51821;
    constexpr int kIcmpOffset = 20; // IPv4 头长（无选项）

    /** 生成长期密钥对 */
    inline void genKeyPair(PrivateKey &sk, PublicKey &pk) {
        crypto::generatePrivateKey(sk);
        pk = crypto::generatePublicKey(sk);
    }

    /** 距 t0 经过的毫秒数 */
    inline double elapsedMs(const std::chrono::steady_clock::time_point &t0) {
        return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    }

    // ---- 校验和 ----
    inline uint16_t inetChecksum(const uint8_t *data, const size_t len) {
        uint32_t sum = 0;
        for (size_t i = 0; i + 1 < len; i += 2) {
            sum += (data[i] << 8) | data[i + 1];
        }
        if (len & 1) {
            sum += data[len - 1] << 8;
        }
        while (sum >> 16) {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        return static_cast<uint16_t>(~sum & 0xffff);
    }

    inline void setIpChecksum(std::vector<uint8_t> &pkt) {
        pkt[10] = 0;
        pkt[11] = 0;
        const auto cs = inetChecksum(pkt.data(), kIcmpOffset);
        pkt[10] = static_cast<uint8_t>(cs >> 8);
        pkt[11] = static_cast<uint8_t>(cs & 0xff);
    }

    inline void setIcmpChecksum(uint8_t *icmp, const size_t icmpLen) {
        icmp[2] = 0;
        icmp[3] = 0;
        const auto cs = inetChecksum(icmp, icmpLen);
        icmp[2] = static_cast<uint8_t>(cs >> 8);
        icmp[3] = static_cast<uint8_t>(cs & 0xff);
    }

    /** 构造 ICMP echo request/reply（IPv4 20B 头 + 8B ICMP + payload） */
    inline std::vector<uint8_t> buildIcmpEcho(const char *src, const char *dst, const uint8_t type, const uint16_t id,
                                              const uint16_t seq, const size_t payloadLen) {
        const size_t total = kIcmpOffset + 8 + payloadLen;
        std::vector<uint8_t> pkt(total, 0);
        uint8_t *ip = pkt.data();
        ip[0] = 0x45; // IPv4 + IHL=5
        ip[2] = static_cast<uint8_t>(total >> 8);
        ip[3] = static_cast<uint8_t>(total & 0xff);
        ip[4] = static_cast<uint8_t>(id >> 8);
        ip[5] = static_cast<uint8_t>(id & 0xff);
        ip[8] = 64; // TTL
        ip[9] = 0x01; // ICMP
        inet_pton(AF_INET, src, ip + 12);
        inet_pton(AF_INET, dst, ip + 16);

        uint8_t *icmp = pkt.data() + kIcmpOffset;
        icmp[0] = type; // 8=request / 0=reply
        icmp[4] = static_cast<uint8_t>(id >> 8);
        icmp[5] = static_cast<uint8_t>(id & 0xff);
        icmp[6] = static_cast<uint8_t>(seq >> 8);
        icmp[7] = static_cast<uint8_t>(seq & 0xff);
        for (size_t i = 0; i < payloadLen; ++i) {
            icmp[8 + i] = static_cast<uint8_t>(0x30 + (i % 64)); // 确定性载荷
        }
        setIcmpChecksum(icmp, total - kIcmpOffset);
        setIpChecksum(pkt);
        return pkt;
    }

    /** 构造 UDP 报文（IPv4 proto=17，UDP 校验和置 0——IPv4 允许） */
    inline std::vector<uint8_t> buildUdpPacket(const char *src, const char *dst, const uint16_t sport,
                                               const uint16_t dport, const std::string &payload) {
        const size_t total = kIcmpOffset + 8 + payload.size();
        std::vector<uint8_t> pkt(total, 0);
        uint8_t *ip = pkt.data();
        ip[0] = 0x45;
        ip[2] = static_cast<uint8_t>(total >> 8);
        ip[3] = static_cast<uint8_t>(total & 0xff);
        ip[4] = 0x56;
        ip[5] = 0x78;
        ip[8] = 64;
        ip[9] = 0x11; // UDP
        inet_pton(AF_INET, src, ip + 12);
        inet_pton(AF_INET, dst, ip + 16);

        uint8_t *udp = pkt.data() + kIcmpOffset;
        udp[0] = static_cast<uint8_t>(sport >> 8);
        udp[1] = static_cast<uint8_t>(sport & 0xff);
        udp[2] = static_cast<uint8_t>(dport >> 8);
        udp[3] = static_cast<uint8_t>(dport & 0xff);
        const auto udpLen = static_cast<uint16_t>(8 + payload.size());
        udp[4] = static_cast<uint8_t>(udpLen >> 8);
        udp[5] = static_cast<uint8_t>(udpLen & 0xff);
        for (size_t i = 0; i < payload.size(); ++i) {
            udp[8 + i] = static_cast<uint8_t>(payload[i]);
        }
        setIpChecksum(pkt);
        return pkt;
    }

    /** 读取包尾 8 字节作为内容指纹（区分 request/reply 载荷） */
    inline std::string payloadTail(const std::vector<uint8_t> &pkt) {
        return {reinterpret_cast<const char *>(pkt.data() + pkt.size() - 8), 8};
    }

    /** poll 等待 + recv 一个数据报；超时返回 false */
    inline bool recvPacket(const int fd, std::vector<uint8_t> &out, const int timeoutMs) {
        pollfd pfd{fd, POLLIN, 0};
        if (poll(&pfd, 1, timeoutMs) <= 0) {
            return false;
        }
        out.resize(65536);
        const ssize_t n = recv(fd, out.data(), out.size(), 0);
        if (n <= 0) {
            return false;
        }
        out.resize(static_cast<size_t>(n));
        return true;
    }

    /** poll 等待任意 fd 可读；超时返回 false */
    inline bool waitReadable(const int fd, const int timeoutMs) {
        pollfd pfd{fd, POLLIN, 0};
        return poll(&pfd, 1, timeoutMs) > 0;
    }

    /** 非阻塞清空一个 tun 测试端口的积压包（防上一用例残包串扰） */
    inline void drainTun(const int fd) {
        std::vector<uint8_t> tmp;
        while (recvPacket(fd, tmp, 0)) {
        }
    }

    /**
     * 注入出站包到模拟网卡（测试端 → 设备 tun 读线程）。
     * blocking fd：接收缓冲满时 write 阻塞，形成背压而不是丢包，可在任意线程调用。
     */
    inline bool writePacket(const int fd, const std::vector<uint8_t> &pkt) {
        return write(fd, pkt.data(), pkt.size()) == static_cast<ssize_t>(pkt.size());
    }

    /** 同 writePacket，但失败时按断言失败处理（仅测试主线程使用） */
    inline void injectPacket(const int fd, const std::vector<uint8_t> &pkt) {
        ASSERT_TRUE(writePacket(fd, pkt)) << "写入模拟网卡失败";
    }

    /** 包目的地址是否等于给定 IPv4 字面量 */
    inline bool dstIs(const std::vector<uint8_t> &pkt, const char *ip) {
        in_addr a{};
        inet_pton(AF_INET, ip, &a);
        return memcmp(pkt.data() + 16, &a.s_addr, 4) == 0;
    }

    /** 服务端"内核"对本机投递的 ICMP echo request 生成 reply（交换 src/dst、type=0、重算校验和） */
    inline std::vector<uint8_t> kernelIcmpReply(const std::vector<uint8_t> &request) {
        std::vector<uint8_t> reply = request;
        std::swap_ranges(reply.begin() + 12, reply.begin() + 16, reply.begin() + 16);
        reply[kIcmpOffset] = 0x00; // echo reply
        setIcmpChecksum(reply.data() + kIcmpOffset, reply.size() - kIcmpOffset);
        setIpChecksum(reply);
        return reply;
    }

    /**
     * socketpair 双向 fd 模拟 VPN 网卡：测试端持 sv[0]，Device 以 sv[1] 为 tunFd。
     * device 侧设 SO_RCVTIMEO：close() 置位退出标记后，阻塞中的 read 最迟在一个超时周期内
     * 醒来退出（真实 tun 由宿主拆网卡唤醒，fake fd 只能靠超时）。
     */
    struct FakeTun {
        int sv[2]{-1, -1};

        bool create() {
            if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0) {
                return false;
            }
            timeval tv{};
            tv.tv_usec = 200000; // 200ms：read 超时返回 -1/EAGAIN
            setsockopt(sv[1], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            return true;
        }

        void closeAll() const {
            if (sv[0] >= 0) {
                close(sv[0]);
            }
            if (sv[1] >= 0) {
                close(sv[1]);
            }
        }
    };

    /** 组网节点：设备 + 模拟网卡 + 握手事件计数 */
    struct NodeCtx {
        std::string name;
        // 计数器先于 device 声明：流日志回调捕获其地址，销毁顺序保证安全
        std::atomic<int> respRecv{0}; // 客户端：收到握手响应
        std::atomic<int> respSend{0}; // 服务端：发出握手响应
        std::atomic<int> initRecv{0}; // 服务端：收到握手请求
        std::atomic<int> initSent{0}; // 实际发出的握手请求（每个已发送的握手包计一次）
        std::unique_ptr<Device> device;
        int testFd = -1;
    };

    /**
     * Server tun 的"内核"模拟：解密后的包经 sendToLocal 交付到模拟网卡后，
     * 由本线程按内核转发语义回注——目的地址为本机则按本机投递生成 ICMP
     * reply，其余按 AllowedIPs 路由（全指向 tun）原样回注转发。
     */
    struct ServerKernel {
        int fd = -1;
        std::atomic<bool> stopping{false};
        std::thread worker;
        std::atomic<uint64_t> forwarded{0};
        std::atomic<uint64_t> localReplied{0};
        std::atomic<uint64_t> dropped{0};

        void start(const int tunFd) {
            fd = tunFd;
            worker = std::thread([this] { loop(); });
        }

        void loop() {
            std::vector<uint8_t> buf;
            while (!stopping.load(std::memory_order_acquire)) {
                if (!recvPacket(fd, buf, 100)) {
                    continue;
                }
                if (dstIs(buf, kServerTunIp)) {
                    // 本机投递：仅处理 ICMP echo request，其余丢弃（无协议栈）
                    if (buf[9] == 0x01 && buf[kIcmpOffset] == 0x08) {
                        const auto reply = kernelIcmpReply(buf);
                        if (write(fd, reply.data(), reply.size()) >= 0) {
                            localReplied.fetch_add(1);
                        }
                    } else {
                        dropped.fetch_add(1);
                    }
                } else {
                    // 转发：AllowedIPs 全部指向 tun，内核原样转出（无 TTL 递减——
                    // 本模拟不改包，中继链路因此可做字节级断言）
                    if (write(fd, buf.data(), buf.size()) >= 0) {
                        forwarded.fetch_add(1);
                    }
                }
            }
        }

        void stop() {
            stopping.store(true, std::memory_order_release);
            if (worker.joinable()) {
                worker.join();
            }
        }
    };

    /** 三设备组网环境（Suite 级一次性建立） */
    struct MeshEnv {
        uint16_t serverPort = kDefaultServerPort;
        // 客户端监听端口：0 = 系统随机分配；非 0 时可从测试侧得知其真实端点
        uint16_t clientAListenPort = 0;
        uint16_t clientBListenPort = 0;
        PrivateKey skS, skA, skB;
        PublicKey pkS, pkA, pkB;
        FakeTun tunS, tunA, tunB;
        NodeCtx server, clientA, clientB;
        ServerKernel kernel;
        bool ready = false;
        std::string error;

        static PeerConfig makeClientPeer(const PublicKey &serverPk, const uint16_t port) {
            PeerConfig peer{};
            peer.public_key = serverPk;
            peer.endpoint.address = Tools::ipAddressForIpv4("127.0.0.1");
            peer.endpoint.port = port;
            peer.allowedIps.push_back(IpAddressArea{Tools::ipAddressForIpv4("10.0.0.0"), 24});
            peer.keepaliveInterval = 15;
            return peer;
        }

        static PeerConfig makeServerSpoke(const PublicKey &clientPk, const char *tunIp) {
            PeerConfig peer{};
            peer.public_key = clientPk;
            // 无 Endpoint：纯被动服务端，真实地址由对端握手包漫游学习
            peer.allowedIps.push_back(IpAddressArea{Tools::ipAddressForIpv4(tunIp), 32});
            peer.keepaliveInterval = 15;
            return peer;
        }

        static void wireStreamLog(NodeCtx &node) {
            node.device->setStreamLog([&node](const StreamLog::Message &m) {
                if (m.messageType == MessageType::HANDSHAKE_RESPONSE && m.direction == StreamLog::RECEIVE) {
                    node.respRecv.fetch_add(1);
                }
                if (m.messageType == MessageType::HANDSHAKE_RESPONSE && m.direction == StreamLog::SEND) {
                    node.respSend.fetch_add(1);
                }
                if (m.messageType == MessageType::HANDSHAKE_INITIATION && m.direction == StreamLog::RECEIVE) {
                    node.initRecv.fetch_add(1);
                }
                if (m.messageType == MessageType::HANDSHAKE_INITIATION && m.direction == StreamLog::SEND) {
                    node.initSent.fetch_add(1);
                }
            });
        }

        static std::shared_ptr<uint32_t> listenPort(const uint16_t port) {
            return port == 0 ? nullptr : std::make_shared<uint32_t>(port);
        }

        bool startDevices() {
            const char *portEnv = getenv("WG_MESH_SERVER_PORT");
            if (portEnv != nullptr && *portEnv != '\0') {
                serverPort = static_cast<uint16_t>(atoi(portEnv));
            }

            genKeyPair(skS, pkS);
            genKeyPair(skA, pkA);
            genKeyPair(skB, pkB);

            // ---- Server（中心）----
            DeviceRegisterConfig drcS{};
            drcS.client.device_name = "mesh-server";
            drcS.client.private_key = skS;
            drcS.client.listener_port = listenPort(serverPort);
            drcS.peers.push_back(makeServerSpoke(pkA, kClientATunIp));
            drcS.peers.push_back(makeServerSpoke(pkB, kClientBTunIp));
            server.name = "server";
            server.device = std::make_unique<Device>(drcS);
            wireStreamLog(server);

            // ---- ClientA / ClientB（分支）----
            DeviceRegisterConfig drcA{};
            drcA.client.device_name = "mesh-client-a";
            drcA.client.private_key = skA;
            drcA.client.listener_port = listenPort(clientAListenPort);
            drcA.peers.push_back(makeClientPeer(pkS, serverPort));
            clientA.name = "clientA";
            clientA.device = std::make_unique<Device>(drcA);
            wireStreamLog(clientA);

            DeviceRegisterConfig drcB{};
            drcB.client.device_name = "mesh-client-b";
            drcB.client.private_key = skB;
            drcB.client.listener_port = listenPort(clientBListenPort);
            drcB.peers.push_back(makeClientPeer(pkS, serverPort));
            clientB.name = "clientB";
            clientB.device = std::make_unique<Device>(drcB);
            wireStreamLog(clientB);

            // ---- 模拟网卡 ----
            if (!tunS.create() || !tunA.create() || !tunB.create()) {
                error = "socketpair 创建失败";
                return false;
            }
            server.testFd = tunS.sv[0];
            clientA.testFd = tunA.sv[0];
            clientB.testFd = tunB.sv[0];

            server.device->initSocketStart([](int &) {});
            clientA.device->initSocketStart([](int &) {});
            clientB.device->initSocketStart([](int &) {});

            server.device->start(static_cast<uint32_t>(tunS.sv[1]));
            clientA.device->start(static_cast<uint32_t>(tunA.sv[1]));
            clientB.device->start(static_cast<uint32_t>(tunB.sv[1]));

            // 服务端 tun 的内核模拟（握手前无包，随时启动安全）
            kernel.start(tunS.sv[0]);
            return true;
        }

        /** 等待双客户端与服务端握手完成（客户端心跳线程自动发起，重试兜底） */
        bool waitHandshake(const int timeoutMs) {
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
            while (std::chrono::steady_clock::now() < deadline) {
                if (clientA.respRecv.load() > 0 && clientB.respRecv.load() > 0 && server.respSend.load() >= 2 &&
                    server.initRecv.load() >= 2) {
                    return true;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
            std::ostringstream oss;
            oss << "握手超时：clientA.respRecv=" << clientA.respRecv.load()
                << " clientB.respRecv=" << clientB.respRecv.load() << " server.initRecv=" << server.initRecv.load()
                << " server.respSend=" << server.respSend.load();
            error = oss.str();
            return false;
        }

        bool start() {
            if (!startDevices()) {
                return false;
            }
            ready = waitHandshake(15000);
            return ready;
        }

        void stop() {
            kernel.stop();
            if (server.device) {
                server.device->close();
            }
            if (clientA.device) {
                clientA.device->close();
            }
            if (clientB.device) {
                clientB.device->close();
            }
            server.device.reset();
            clientA.device.reset();
            clientB.device.reset();
            tunS.closeAll();
            tunA.closeAll();
            tunB.closeAll();
        }
    };
} // namespace wg_mesh_test

#endif // WG_TESTS_MESH_TEST_UTIL_H
