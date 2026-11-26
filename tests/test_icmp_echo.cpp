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
 */

/**
 * ICMP / ICMPv6 echo 代答
 *
 * 背景（2026-11-25 真机）：HarmonyOS 按应用 uid 决定哪些流量进三方 VPN 的虚拟网卡，
 * 内核替本机生成的 ICMP 回包不在其中——发往手机隧道地址的 ping 有去无回，与 AllowedIPs
 * 无关。核心在解密后直接构造 echo reply 发回，请求不再写入网卡。
 *
 * 1. 报文构造（纯函数 tools/icmp_echo）：只代答"发往本端隧道地址、未分片、无选项/扩展头、
 *    校验和正确"的 echo request；校验和用测试侧的独立实现交叉验证。
 * 2. 隧道端到端：PC ↔ 手机两台设备经真实加密隧道互通，手机代答、请求不落网卡。
 *
 * Created on 2026/11/26.
 * @author leojay`fu
 */

#include "mesh_test_util.h"
#include "tools/icmp_echo.h"

#include <cstring>

using namespace wg_mesh_test;

namespace {
    // 各用例独占端口，避免与组网中继（51821）、握手回归（51831-51835）互相干扰
    constexpr uint16_t kPhonePortV4 = 51841;
    constexpr uint16_t kPhonePortNoAnswer = 51842;
    constexpr uint16_t kPhonePortPassThrough = 51843;
    constexpr uint16_t kPhonePortV6 = 51844;

    constexpr size_t kIpv6HeaderLen = 40;
    constexpr unsigned kProtoIcmpv6 = 58;

    /** 手机端的本端隧道地址（IPv4） */
    std::vector<IPAddress> ownServerV4() {
        return std::vector<IPAddress>{Tools::ipAddressForIpv4(kServerTunIp)};
    }

    /** 两端的隧道地址（字符串形式） */
    struct TunnelPair {
        const char *pc;
        const char *phone;
    };

    /** ICMPv6 echo 报文的可变字段 */
    struct Ipv6EchoSpec {
        uint8_t type; // 128=request / 129=reply
        uint16_t id;
        uint16_t seq;
        size_t payloadLen;
    };

    /** 轮询等待条件成立；超时返回 false */
    template <typename Pred>
    bool waitCondition(Pred pred, const int timeoutMs) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
        while (std::chrono::steady_clock::now() < deadline) {
            if (pred()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        return pred();
    }

    // 测试侧按算术方式拆合网络序字节，与被测代码的 memcpy + ntohs/htonl 写法相互独立
    void put16(uint8_t *p, const unsigned value) {
        p[0] = static_cast<uint8_t>(value / 256U);
        p[1] = static_cast<uint8_t>(value % 256U);
    }

    void put32(uint8_t *p, const uint32_t value) {
        p[0] = static_cast<uint8_t>(value / 0x1000000U);
        p[1] = static_cast<uint8_t>((value / 0x10000U) % 256U);
        p[2] = static_cast<uint8_t>((value / 256U) % 256U);
        p[3] = static_cast<uint8_t>(value % 256U);
    }

    unsigned get16(const uint8_t *p) {
        return static_cast<unsigned>(p[0]) * 256U + p[1];
    }

    /**
     * 测试侧独立实现：ICMPv6 校验和 = 伪首部（IPv6 头里的源、目的地址、上层包长、3 个 0、
     * 下一报头）+ ICMP 报文，再用测试工具的 inetChecksum 求和
     */
    uint16_t icmpv6ChecksumOf(const uint8_t *ipv6Header, const size_t len, const uint8_t *icmp) {
        std::vector<uint8_t> buf;
        buf.insert(buf.end(), ipv6Header + 8, ipv6Header + 24);
        buf.insert(buf.end(), ipv6Header + 24, ipv6Header + 40);
        uint8_t upperLen[4];
        put32(upperLen, static_cast<uint32_t>(len));
        buf.insert(buf.end(), upperLen, upperLen + 4);
        const uint8_t nextHeader[4] = {0, 0, 0, static_cast<uint8_t>(kProtoIcmpv6)};
        buf.insert(buf.end(), nextHeader, nextHeader + 4);
        buf.insert(buf.end(), icmp, icmp + len);
        return inetChecksum(buf.data(), buf.size());
    }

    /** 构造 ICMPv6 echo（40B 固定头 + 8B ICMP + payload），Traffic Class/Flow Label 取非零值 */
    std::vector<uint8_t> buildIcmpv6Echo(const TunnelPair &tun, const Ipv6EchoSpec &spec) {
        const unsigned icmpLen = static_cast<unsigned>(8 + spec.payloadLen);
        std::vector<uint8_t> pkt(kIpv6HeaderLen + spec.payloadLen + 8, 0);
        uint8_t *ip = pkt.data();
        ip[0] = 0x60;
        ip[1] = 0x02;
        ip[3] = 0x15;
        put16(ip + 4, icmpLen);
        ip[6] = static_cast<uint8_t>(kProtoIcmpv6);
        ip[7] = 64; // Hop Limit
        inet_pton(AF_INET6, tun.pc, ip + 8);
        inet_pton(AF_INET6, tun.phone, ip + 24);

        uint8_t *icmp = pkt.data() + kIpv6HeaderLen;
        icmp[0] = spec.type;
        put16(icmp + 4, spec.id);
        put16(icmp + 6, spec.seq);
        for (size_t i = 0; i < spec.payloadLen; ++i) {
            icmp[8 + i] = static_cast<uint8_t>(0x40 + (i % 64));
        }
        put16(icmp + 2, icmpv6ChecksumOf(ip, icmpLen, icmp));
        return pkt;
    }

    /** 回包是否就是该请求的 IPv4 echo reply：地址对调、type=0、id/seq/载荷原样、校验和有效 */
    void expectIpv4EchoReplyOf(const std::vector<uint8_t> &request, const std::vector<uint8_t> &reply) {
        ASSERT_EQ(reply.size(), request.size());
        EXPECT_EQ(reply[0], 0x45);
        EXPECT_EQ(reply[8], 64) << "TTL";
        EXPECT_EQ(reply[9], 0x01) << "协议应为 ICMP";
        EXPECT_EQ(inetChecksum(reply.data(), kIcmpOffset), 0) << "IP 头校验和无效";
        EXPECT_EQ(memcmp(reply.data() + 12, request.data() + 16, 4), 0) << "回包源地址应为请求的目的地址";
        EXPECT_EQ(memcmp(reply.data() + 16, request.data() + 12, 4), 0) << "回包目的地址应为请求的源地址";
        EXPECT_EQ(reply[kIcmpOffset], 0x00) << "应为 echo reply";
        EXPECT_EQ(reply[kIcmpOffset + 1], 0x00) << "code 应为 0";
        EXPECT_EQ(
            memcmp(reply.data() + kIcmpOffset + 4, request.data() + kIcmpOffset + 4, request.size() - kIcmpOffset - 4),
            0)
            << "identifier/序列号/载荷应原样带回";
        EXPECT_EQ(inetChecksum(reply.data() + kIcmpOffset, reply.size() - kIcmpOffset), 0) << "ICMP 校验和无效";
    }

    /**
     * 启动 "PC ↔ 手机" 一对设备并等握手完成
     *
     * 手机纯被动（无 Endpoint），会话由 PC 心跳线程发起；pcAllowedIps/phoneAllowedIps
     * 决定两端的隧道可达范围，phoneAddresses 是手机端的本端隧道地址（为空则不代答）
     */
    bool startPair(const uint16_t phonePort, const std::vector<IPAddress> &phoneAddresses,
                   const std::vector<IpAddressArea> &pcAllowedIps, const std::vector<IpAddressArea> &phoneAllowedIps,
                   NodeCtx &pc, NodeCtx &phone, FakeTun &tunPc, FakeTun &tunPhone) {
        PrivateKey skPc, skPhone;
        PublicKey pkPc, pkPhone;
        genKeyPair(skPc, pkPc);
        genKeyPair(skPhone, pkPhone);

        DeviceRegisterConfig drcPhone{};
        drcPhone.client.device_name = "icmp-phone";
        drcPhone.client.private_key = skPhone;
        drcPhone.client.listener_port = std::make_shared<uint32_t>(phonePort);
        drcPhone.client.addresses = phoneAddresses;
        PeerConfig phonePeer{};
        phonePeer.public_key = pkPc;
        phonePeer.allowedIps = phoneAllowedIps;
        phonePeer.keepaliveInterval = 15;
        drcPhone.peers.push_back(phonePeer);
        phone.name = "phone";
        phone.device = std::make_unique<Device>(drcPhone);
        MeshEnv::wireStreamLog(phone);

        DeviceRegisterConfig drcPc{};
        drcPc.client.device_name = "icmp-pc";
        drcPc.client.private_key = skPc;
        PeerConfig pcPeer{};
        pcPeer.public_key = pkPhone;
        pcPeer.endpoint.address = Tools::ipAddressForIpv4("127.0.0.1");
        pcPeer.endpoint.port = phonePort;
        pcPeer.allowedIps = pcAllowedIps;
        pcPeer.keepaliveInterval = 15;
        drcPc.peers.push_back(pcPeer);
        pc.name = "pc";
        pc.device = std::make_unique<Device>(drcPc);
        MeshEnv::wireStreamLog(pc);

        if (!tunPc.create() || !tunPhone.create()) {
            return false;
        }
        pc.testFd = tunPc.sv[0];
        phone.testFd = tunPhone.sv[0];
        pc.device->initSocketStart([](int &) {});
        phone.device->initSocketStart([](int &) {});
        phone.device->start(static_cast<uint32_t>(tunPhone.sv[1]));
        pc.device->start(static_cast<uint32_t>(tunPc.sv[1]));
        return waitCondition([&pc] { return pc.respRecv.load() > 0; }, 15000);
    }

    void stopPair(NodeCtx &pc, NodeCtx &phone, FakeTun &tunPc, FakeTun &tunPhone) {
        pc.device->close();
        phone.device->close();
        tunPc.closeAll();
        tunPhone.closeAll();
    }
} // namespace

// ==================== 报文构造 ====================

TEST(IcmpEchoTest, Ipv4EchoToOwnAddressBuildsValidReply) {
    const auto request = buildIcmpEcho(kClientATunIp, kServerTunIp, 8, 0x1234, 7, 32);
    std::vector<uint8_t> reply;
    ASSERT_TRUE(Tools::buildEchoReply(request.data(), request.size(), ownServerV4(), reply));
    expectIpv4EchoReplyOf(request, reply);

    // 与"内核式"构造（原样拷贝请求头、仅对调地址、改 type、重算校验和）逐字节比对：
    // 只有 IP 标识（本实现取 0）与随后的 IP 头校验和不同
    const auto reference = kernelIcmpReply(request);
    ASSERT_EQ(reference.size(), reply.size());
    for (size_t i = 0; i < reply.size(); ++i) {
        if (i == 4 || i == 5 || i == 10 || i == 11) {
            continue;
        }
        EXPECT_EQ(reply[i], reference[i]) << "第 " << i << " 字节与内核式构造不一致";
    }
    EXPECT_EQ(reply[4], 0);
    EXPECT_EQ(reply[5], 0);
}

TEST(IcmpEchoTest, OddPayloadLengthIsHandled) {
    // 33 字节载荷 → ICMP 报文长 41（奇数）：校验和的尾字节处理
    const auto request = buildIcmpEcho(kClientATunIp, kServerTunIp, 8, 1, 1, 33);
    std::vector<uint8_t> reply;
    ASSERT_TRUE(Tools::buildEchoReply(request.data(), request.size(), ownServerV4(), reply));
    expectIpv4EchoReplyOf(request, reply);
}

TEST(IcmpEchoTest, EmptyIcmpPayloadIsHandled) {
    const auto request = buildIcmpEcho(kClientATunIp, kServerTunIp, 8, 1, 1, 0);
    std::vector<uint8_t> reply;
    ASSERT_TRUE(Tools::buildEchoReply(request.data(), request.size(), ownServerV4(), reply));
    expectIpv4EchoReplyOf(request, reply);
}

TEST(IcmpEchoTest, AddressNotInOwnListIsIgnored) {
    // 发往别的地址：不是找本端的，照旧交给网卡
    const std::vector<IPAddress> other{Tools::ipAddressForIpv4(kClientBTunIp)};
    const auto request = buildIcmpEcho(kClientATunIp, kServerTunIp, 8, 1, 1, 8);
    std::vector<uint8_t> reply;
    EXPECT_FALSE(Tools::buildEchoReply(request.data(), request.size(), other, reply));
    EXPECT_TRUE(reply.empty());
}

TEST(IcmpEchoTest, EmptyOwnListIsIgnored) {
    const auto request = buildIcmpEcho(kClientATunIp, kServerTunIp, 8, 1, 1, 8);
    std::vector<uint8_t> reply;
    EXPECT_FALSE(Tools::buildEchoReply(request.data(), request.size(), {}, reply));
}

TEST(IcmpEchoTest, OwnListMayContainBothFamilies) {
    const std::vector<IPAddress> own{
        Tools::ipAddressForIpv6("fd00::1"),
        Tools::ipAddressForIpv4(kServerTunIp),
    };
    const auto request = buildIcmpEcho(kClientATunIp, kServerTunIp, 8, 1, 1, 8);
    std::vector<uint8_t> reply;
    ASSERT_TRUE(Tools::buildEchoReply(request.data(), request.size(), own, reply));
    expectIpv4EchoReplyOf(request, reply);
}

TEST(IcmpEchoTest, NonIcmpPacketToOwnAddressIsIgnored) {
    const auto udp = buildUdpPacket(kClientATunIp, kServerTunIp, 40000, 53, "query");
    std::vector<uint8_t> reply;
    EXPECT_FALSE(Tools::buildEchoReply(udp.data(), udp.size(), ownServerV4(), reply));
}

TEST(IcmpEchoTest, IcmpThatIsNotEchoRequestIsIgnored) {
    std::vector<uint8_t> reply;
    // echo reply（type 0）：对端发来的回包不该再被"回答回答"
    const auto echoReply = buildIcmpEcho(kClientATunIp, kServerTunIp, 0, 1, 1, 8);
    EXPECT_FALSE(Tools::buildEchoReply(echoReply.data(), echoReply.size(), ownServerV4(), reply));
    // 其它类型（type 13 = timestamp 请求）
    const auto other = buildIcmpEcho(kClientATunIp, kServerTunIp, 13, 1, 1, 8);
    EXPECT_FALSE(Tools::buildEchoReply(other.data(), other.size(), ownServerV4(), reply));
}

TEST(IcmpEchoTest, FragmentedPacketIsIgnored) {
    // More Fragments 置位：分片重组是内核的事
    auto moreFragments = buildIcmpEcho(kClientATunIp, kServerTunIp, 8, 1, 1, 8);
    moreFragments[6] = 0x20;
    std::vector<uint8_t> reply;
    EXPECT_FALSE(Tools::buildEchoReply(moreFragments.data(), moreFragments.size(), ownServerV4(), reply));

    // 片偏移非 0：非首片
    auto notFirst = buildIcmpEcho(kClientATunIp, kServerTunIp, 8, 1, 1, 8);
    notFirst[7] = 0x01;
    EXPECT_FALSE(Tools::buildEchoReply(notFirst.data(), notFirst.size(), ownServerV4(), reply));
}

TEST(IcmpEchoTest, Ipv4HeaderWithOptionsIsIgnored) {
    auto withOptions = buildIcmpEcho(kClientATunIp, kServerTunIp, 8, 1, 1, 8);
    withOptions[0] = 0x46; // IHL = 6
    std::vector<uint8_t> reply;
    EXPECT_FALSE(Tools::buildEchoReply(withOptions.data(), withOptions.size(), ownServerV4(), reply));
}

TEST(IcmpEchoTest, TruncatedPacketIsIgnored) {
    const auto request = buildIcmpEcho(kClientATunIp, kServerTunIp, 8, 1, 1, 32);
    std::vector<uint8_t> reply;
    EXPECT_FALSE(Tools::buildEchoReply(request.data(), request.size() - 5, ownServerV4(), reply));
    EXPECT_FALSE(Tools::buildEchoReply(request.data(), 8, ownServerV4(), reply));
    EXPECT_FALSE(Tools::buildEchoReply(request.data(), 0, ownServerV4(), reply));
}

TEST(IcmpEchoTest, BadChecksumIsIgnored) {
    auto request = buildIcmpEcho(kClientATunIp, kServerTunIp, 8, 1, 1, 32);
    request[kIcmpOffset + 2] = static_cast<uint8_t>(request[kIcmpOffset + 2] + 1U);
    std::vector<uint8_t> reply;
    EXPECT_FALSE(Tools::buildEchoReply(request.data(), request.size(), ownServerV4(), reply));
}

TEST(IcmpEchoTest, NullRequestIsSafe) {
    std::vector<uint8_t> reply;
    EXPECT_FALSE(Tools::buildEchoReply(nullptr, 0, ownServerV4(), reply));
    EXPECT_FALSE(Tools::isOwnAddress(Tools::ipAddressForIpv4(kServerTunIp), {}));
    EXPECT_TRUE(Tools::isOwnAddress(Tools::ipAddressForIpv4(kServerTunIp), ownServerV4()));
}

TEST(IcmpEchoTest, Ipv6EchoToOwnAddressBuildsValidReply) {
    const TunnelPair tun{"fd00::2", "fd00::1"};
    const std::vector<IPAddress> own{Tools::ipAddressForIpv6("fd00::1")};
    const auto request = buildIcmpv6Echo(tun, Ipv6EchoSpec{128, 0x4321, 3, 20});
    std::vector<uint8_t> reply;
    ASSERT_TRUE(Tools::buildEchoReply(request.data(), request.size(), own, reply));

    ASSERT_EQ(reply.size(), request.size());
    const uint8_t *ip = reply.data();
    EXPECT_EQ(ip[0], 0x60);
    EXPECT_EQ(memcmp(reply.data() + 1, request.data() + 1, 3), 0) << "Traffic Class/Flow Label 应原样带回";
    EXPECT_EQ(get16(ip + 4), 28U) << "Payload Length";
    EXPECT_EQ(ip[6], kProtoIcmpv6);
    EXPECT_EQ(ip[7], 64) << "Hop Limit";
    EXPECT_EQ(memcmp(ip + 8, request.data() + 24, 16), 0) << "回包源地址应为请求的目的地址";
    EXPECT_EQ(memcmp(ip + 24, request.data() + 8, 16), 0) << "回包目的地址应为请求的源地址";

    const uint8_t *icmp = reply.data() + kIpv6HeaderLen;
    EXPECT_EQ(icmp[0], 129) << "应为 ICMPv6 echo reply";
    EXPECT_EQ(icmp[1], 0) << "code 应为 0";
    EXPECT_EQ(memcmp(icmp + 4, request.data() + kIpv6HeaderLen + 4, 24), 0) << "identifier/序列号/载荷应原样带回";
    EXPECT_EQ(icmpv6ChecksumOf(ip, 28, icmp), 0) << "ICMPv6 校验和无效";
}

TEST(IcmpEchoTest, Ipv6AddressNotInOwnListIsIgnored) {
    const TunnelPair tun{"fd00::2", "fd00::1"};
    const std::vector<IPAddress> other{Tools::ipAddressForIpv6("fd00::9")};
    const auto request = buildIcmpv6Echo(tun, Ipv6EchoSpec{128, 1, 1, 20});
    std::vector<uint8_t> reply;
    EXPECT_FALSE(Tools::buildEchoReply(request.data(), request.size(), other, reply));
    // IPv4 的本端地址不匹配 IPv6 请求（族不同）
    EXPECT_FALSE(Tools::buildEchoReply(request.data(), request.size(), ownServerV4(), reply));
}

TEST(IcmpEchoTest, Ipv6WithExtensionHeaderIsIgnored) {
    const TunnelPair tun{"fd00::2", "fd00::1"};
    const std::vector<IPAddress> own{Tools::ipAddressForIpv6("fd00::1")};
    auto withExt = buildIcmpv6Echo(tun, Ipv6EchoSpec{128, 1, 1, 20});
    withExt[6] = 0; // Hop-by-Hop Options 在 ICMPv6 之前
    std::vector<uint8_t> reply;
    EXPECT_FALSE(Tools::buildEchoReply(withExt.data(), withExt.size(), own, reply));
}

TEST(IcmpEchoTest, Ipv6BadChecksumIsIgnored) {
    const TunnelPair tun{"fd00::2", "fd00::1"};
    const std::vector<IPAddress> own{Tools::ipAddressForIpv6("fd00::1")};
    auto request = buildIcmpv6Echo(tun, Ipv6EchoSpec{128, 1, 1, 20});
    request[kIpv6HeaderLen + 2] = static_cast<uint8_t>(request[kIpv6HeaderLen + 2] + 1U);
    std::vector<uint8_t> reply;
    EXPECT_FALSE(Tools::buildEchoReply(request.data(), request.size(), own, reply));
}

TEST(IcmpEchoTest, Ipv6TruncatedPacketIsIgnored) {
    const TunnelPair tun{"fd00::2", "fd00::1"};
    const std::vector<IPAddress> own{Tools::ipAddressForIpv6("fd00::1")};
    const auto request = buildIcmpv6Echo(tun, Ipv6EchoSpec{128, 1, 1, 20});
    std::vector<uint8_t> reply;
    EXPECT_FALSE(Tools::buildEchoReply(request.data(), request.size() - 1, own, reply));
}

// ==================== 隧道端到端 ====================

TEST(IcmpEchoTest, DeviceAnswersEchoToOwnTunnelAddress) {
    NodeCtx pc;
    NodeCtx phone;
    FakeTun tunPc, tunPhone;
    const std::vector<IpAddressArea> pcAllowed{IpAddressArea{Tools::ipAddressForIpv4("10.0.0.0"), 24}};
    const std::vector<IpAddressArea> phoneAllowed{IpAddressArea{Tools::ipAddressForIpv4(kClientATunIp), 32}};
    ASSERT_TRUE(startPair(kPhonePortV4, ownServerV4(), pcAllowed, phoneAllowed, pc, phone, tunPc, tunPhone))
        << "握手未完成";

    const auto request = buildIcmpEcho(kClientATunIp, kServerTunIp, 8, 0x1234, 7, 32);
    injectPacket(pc.testFd, request);

    std::vector<uint8_t> got;
    ASSERT_TRUE(recvPacket(pc.testFd, got, 3000)) << "3 秒内未收到 echo reply";
    expectIpv4EchoReplyOf(request, got);

    // 请求已被核心消费，不再写入手机的网卡
    std::vector<uint8_t> leaked;
    EXPECT_FALSE(recvPacket(phone.testFd, leaked, 300)) << "echo request 不应再写入网卡";

    stopPair(pc, phone, tunPc, tunPhone);
}

TEST(IcmpEchoTest, DeviceWithoutAddressesPassesEchoToTun) {
    // 宿主未下发本端地址：不代答，请求照旧写入网卡（原有行为不变）
    NodeCtx pc;
    NodeCtx phone;
    FakeTun tunPc, tunPhone;
    const std::vector<IpAddressArea> pcAllowed{IpAddressArea{Tools::ipAddressForIpv4("10.0.0.0"), 24}};
    const std::vector<IpAddressArea> phoneAllowed{IpAddressArea{Tools::ipAddressForIpv4(kClientATunIp), 32}};
    ASSERT_TRUE(startPair(kPhonePortNoAnswer, {}, pcAllowed, phoneAllowed, pc, phone, tunPc, tunPhone)) << "握手未完成";

    const auto request = buildIcmpEcho(kClientATunIp, kServerTunIp, 8, 1, 1, 16);
    injectPacket(pc.testFd, request);

    std::vector<uint8_t> got;
    ASSERT_TRUE(recvPacket(phone.testFd, got, 3000)) << "echo request 应原样写入网卡";
    EXPECT_EQ(got, request);
    EXPECT_FALSE(recvPacket(pc.testFd, got, 300)) << "未代答时不应有回包";

    stopPair(pc, phone, tunPc, tunPhone);
}

TEST(IcmpEchoTest, EchoToOtherAddressPassesThroughToTun) {
    // 发往隧道网段里别的地址（不是手机自己的）：不代答，照旧写入网卡交给内核转发
    NodeCtx pc;
    NodeCtx phone;
    FakeTun tunPc, tunPhone;
    const std::vector<IpAddressArea> pcAllowed{IpAddressArea{Tools::ipAddressForIpv4("10.0.0.0"), 24}};
    const std::vector<IpAddressArea> phoneAllowed{IpAddressArea{Tools::ipAddressForIpv4(kClientATunIp), 32}};
    ASSERT_TRUE(startPair(kPhonePortPassThrough, ownServerV4(), pcAllowed, phoneAllowed, pc, phone, tunPc, tunPhone))
        << "握手未完成";

    const auto request = buildIcmpEcho(kClientATunIp, "10.0.0.9", 8, 1, 1, 16);
    injectPacket(pc.testFd, request);

    std::vector<uint8_t> got;
    ASSERT_TRUE(recvPacket(phone.testFd, got, 3000)) << "非本端地址的 echo request 应原样写入网卡";
    EXPECT_EQ(got, request);
    EXPECT_FALSE(recvPacket(pc.testFd, got, 300)) << "不应有回包";

    stopPair(pc, phone, tunPc, tunPhone);
}

TEST(IcmpEchoTest, DeviceAnswersIpv6EchoToOwnTunnelAddress) {
    NodeCtx pc;
    NodeCtx phone;
    FakeTun tunPc, tunPhone;
    const TunnelPair tun{"fd00::2", "fd00::1"};
    const std::vector<IpAddressArea> pcAllowed{IpAddressArea{Tools::ipAddressForIpv6("fd00::"), 64}};
    const std::vector<IpAddressArea> phoneAllowed{IpAddressArea{Tools::ipAddressForIpv6("fd00::2"), 128}};
    const std::vector<IPAddress> phoneOwn{Tools::ipAddressForIpv6("fd00::1")};
    ASSERT_TRUE(startPair(kPhonePortV6, phoneOwn, pcAllowed, phoneAllowed, pc, phone, tunPc, tunPhone)) << "握手未完成";

    const auto request = buildIcmpv6Echo(tun, Ipv6EchoSpec{128, 0x4321, 9, 12});
    injectPacket(pc.testFd, request);

    std::vector<uint8_t> got;
    ASSERT_TRUE(recvPacket(pc.testFd, got, 3000)) << "3 秒内未收到 ICMPv6 echo reply";
    ASSERT_EQ(got.size(), request.size());
    const uint8_t *icmp = got.data() + kIpv6HeaderLen;
    EXPECT_EQ(icmp[0], 129) << "应为 ICMPv6 echo reply";
    EXPECT_EQ(memcmp(got.data() + 8, request.data() + 24, 16), 0) << "回包源地址应为请求的目的地址";
    EXPECT_EQ(memcmp(got.data() + 24, request.data() + 8, 16), 0) << "回包目的地址应为请求的源地址";
    EXPECT_EQ(memcmp(icmp + 4, request.data() + kIpv6HeaderLen + 4, 16), 0) << "identifier/序列号/载荷应原样带回";
    EXPECT_EQ(icmpv6ChecksumOf(got.data(), 20, icmp), 0) << "ICMPv6 校验和无效";

    std::vector<uint8_t> leaked;
    EXPECT_FALSE(recvPacket(phone.testFd, leaked, 300)) << "echo request 不应再写入网卡";

    stopPair(pc, phone, tunPc, tunPhone);
}
