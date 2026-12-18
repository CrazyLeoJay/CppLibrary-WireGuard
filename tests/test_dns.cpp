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
 * Created by Leojay on 2026/4/22.
 *
 * @author leojay`fu
 * @email crazyleojay@163.com
 * @url https://github.com/CrazyLeoJay
 */
#include "gtest/gtest.h"
#include "tools/dns_authority.h"
#include "tools/peer_domain.h"
#include "tools/wg_dns.h"


void printIps(const std::string &domain) {
    const std::vector<WireGuard::IPAddress> allResult = WireGuard::DNS::readDomainToIpAll(domain);
    LOG_INFO("%s : ", domain.c_str());
    for (auto ip_address: allResult) {
        LOG_INFO("\t\tIP：%s", ip_address.toIpStr().c_str());
    }
}

TEST(DNS, testDomainToIp) {
    printIps("www.baidu.com");
    printIps("www.google.com");
    printIps("leojay.synology.me");
}

// ===== 原始DNS查询报文构建与解析（公网DNS直查，绕过路由器NAT硬回流） =====

TEST(DNS, buildDnsQueryStructure) {
    const auto q = WireGuard::DNS::buildDnsQuery(0x1234, "leojay.synology.me", 1);
    // 12字节Header + QNAME(1+6 + 1+8 + 1+2 + 1结束符=20) + QTYPE(2) + QCLASS(2) = 36
    ASSERT_EQ(q.size(), static_cast<size_t>(36));
    EXPECT_EQ(q[0], 0x12); // 事务ID
    EXPECT_EQ(q[1], 0x34);
    EXPECT_EQ(q[2], 0x01); // FLAGS: RD=1
    EXPECT_EQ(q[3], 0x00);
    EXPECT_EQ(q[4], 0x00); // QDCOUNT=1
    EXPECT_EQ(q[5], 0x01);
    // QNAME首标签：len=6, "leojay"
    EXPECT_EQ(q[12], 6);
    EXPECT_EQ(q[13], 'l');
    // QNAME结束符
    EXPECT_EQ(q[q.size() - 5], 0x00);
    // QTYPE=1(A)
    EXPECT_EQ(q[q.size() - 4], 0x00);
    EXPECT_EQ(q[q.size() - 3], 0x01);
    // QCLASS=1(IN)
    EXPECT_EQ(q[q.size() - 2], 0x00);
    EXPECT_EQ(q[q.size() - 1], 0x01);
}

TEST(DNS, parseDnsResponseARecord) {
    // 用查询报文拼出响应：Header+Question一致，改FLAGS为响应，追加一条A记录（带压缩指针）
    const auto query = WireGuard::DNS::buildDnsQuery(0xABCD, "leojay.synology.me", 1);
    std::vector<uint8_t> resp(query.begin(), query.end());
    resp[2] = 0x81; // QR=1, RD=1
    resp[3] = 0x80; // RA=1
    resp[6] = 0x00; // ANCOUNT=1
    resp[7] = 0x01;
    // Answer: Name=压缩指针指向偏移12, TYPE=A, CLASS=IN, TTL=60, RDLENGTH=4, RDATA=125.121.122.213
    resp.push_back(0xC0);
    resp.push_back(0x0C);
    resp.push_back(0x00);
    resp.push_back(0x01);
    resp.push_back(0x00);
    resp.push_back(0x01);
    resp.push_back(0x00);
    resp.push_back(0x00);
    resp.push_back(0x00);
    resp.push_back(60);
    resp.push_back(0x00);
    resp.push_back(0x04);
    resp.push_back(125);
    resp.push_back(121);
    resp.push_back(122);
    resp.push_back(213);

    WireGuard::IPAddress out{};
    ASSERT_TRUE(WireGuard::DNS::parseDnsResponse(resp, 0xABCD, 1, out));
    EXPECT_EQ(out.family, WireGuard::IPAddress::IPv4);
    // 网络字节序逐字节比对
    const auto *bytes = reinterpret_cast<const uint8_t *>(&out.ip.ipv4);
    EXPECT_EQ(bytes[0], 125);
    EXPECT_EQ(bytes[1], 121);
    EXPECT_EQ(bytes[2], 122);
    EXPECT_EQ(bytes[3], 213);
}

TEST(DNS, parseDnsResponseRejectsWrongId) {
    const auto query = WireGuard::DNS::buildDnsQuery(0xABCD, "a.b", 1);
    std::vector<uint8_t> resp(query.begin(), query.end());
    resp[2] = 0x81;
    resp[3] = 0x80;
    WireGuard::IPAddress out{};
    EXPECT_FALSE(WireGuard::DNS::parseDnsResponse(resp, 0x1111, 1, out));
}

TEST(DNS, parseDnsResponseSkipsCname) {
    // Answer第一条是CNAME，第二条才是A：应跳过CNAME取到A记录
    const auto query = WireGuard::DNS::buildDnsQuery(0xBEEF, "leojay.synology.me", 1);
    std::vector<uint8_t> resp(query.begin(), query.end());
    resp[2] = 0x81;
    resp[3] = 0x80;
    resp[6] = 0x00;
    resp[7] = 0x02; // ANCOUNT=2
    // Answer1: Name=指针, TYPE=5(CNAME), CLASS=IN, TTL=60, RDLENGTH=15, RDATA=指针(指向QNAME内第二个标签后)
    resp.push_back(0xC0);
    resp.push_back(0x0C);
    resp.push_back(0x00);
    resp.push_back(0x05);
    resp.push_back(0x00);
    resp.push_back(0x01);
    resp.push_back(0x00);
    resp.push_back(0x00);
    resp.push_back(0x00);
    resp.push_back(60);
    resp.push_back(0x00);
    resp.push_back(0x02);
    resp.push_back(0xC0);
    resp.push_back(0x0F); // 随意的压缩指针占位
    // Answer2: Name=指针, TYPE=A, ...
    resp.push_back(0xC0);
    resp.push_back(0x0C);
    resp.push_back(0x00);
    resp.push_back(0x01);
    resp.push_back(0x00);
    resp.push_back(0x01);
    resp.push_back(0x00);
    resp.push_back(0x00);
    resp.push_back(0x00);
    resp.push_back(30);
    resp.push_back(0x00);
    resp.push_back(0x04);
    resp.push_back(1);
    resp.push_back(2);
    resp.push_back(3);
    resp.push_back(4);

    WireGuard::IPAddress out{};
    ASSERT_TRUE(WireGuard::DNS::parseDnsResponse(resp, 0xBEEF, 1, out));
    const auto *bytes = reinterpret_cast<const uint8_t *>(&out.ip.ipv4);
    EXPECT_EQ(bytes[0], 1);
    EXPECT_EQ(bytes[3], 4);
}

// ===== 报文结构解析（权威直查要读 NS 记录、glue 与 AA 标志） =====

namespace {
    void putUint16(std::vector<uint8_t> &out, const uint16_t value) {
        out.push_back(static_cast<uint8_t>(value >> 8));
        out.push_back(static_cast<uint8_t>(value & 0xFF));
    }

    void putUint32(std::vector<uint8_t> &out, const uint32_t value) {
        for (int shift = 24; shift >= 0; shift -= 8) {
            out.push_back(static_cast<uint8_t>(value >> shift));
        }
    }

    /** 以标签长度前缀编码域名 */
    std::vector<uint8_t> encodeName(const std::string &name) {
        std::vector<uint8_t> out;
        std::string label;
        for (size_t i = 0; i <= name.size(); ++i) {
            if (i == name.size() || name[i] == '.') {
                if (!label.empty()) {
                    out.push_back(static_cast<uint8_t>(label.size()));
                    out.insert(out.end(), label.begin(), label.end());
                    label.clear();
                }
            } else {
                label += name[i];
            }
        }
        out.push_back(0);
        return out;
    }

    /** 追加一条资源记录；属主名用压缩指针指向 nameOffset */
    void appendRecord(std::vector<uint8_t> &resp, const size_t nameOffset, const uint16_t type, const uint32_t ttl,
                      const std::vector<uint8_t> &rdata) {
        resp.push_back(0xC0);
        resp.push_back(static_cast<uint8_t>(nameOffset));
        putUint16(resp, type);
        putUint16(resp, 1); // CLASS=IN
        putUint32(resp, ttl);
        putUint16(resp, static_cast<uint16_t>(rdata.size()));
        resp.insert(resp.end(), rdata.begin(), rdata.end());
    }

    /** 把查询报文的头部改成应答：FLAGS 与应答/授权/附加三段的记录数 */
    void setHeader(std::vector<uint8_t> &resp, const uint16_t flags, const uint16_t answers,
                   const uint16_t authority = 0, const uint16_t additional = 0) {
        resp[2] = static_cast<uint8_t>(flags >> 8);
        resp[3] = static_cast<uint8_t>(flags & 0xFF);
        resp[6] = static_cast<uint8_t>(answers >> 8);
        resp[7] = static_cast<uint8_t>(answers & 0xFF);
        resp[8] = static_cast<uint8_t>(authority >> 8);
        resp[9] = static_cast<uint8_t>(authority & 0xFF);
        resp[10] = static_cast<uint8_t>(additional >> 8);
        resp[11] = static_cast<uint8_t>(additional & 0xFF);
    }

    /** 应答里第一条 A/AAAA 记录的地址文本（不带方括号） */
    std::string firstAddressText(const WireGuard::DNS::DnsMessage &message, const uint16_t qtype) {
        for (const auto &record: message.answers) {
            if (record.type == qtype && record.hasAddress) {
                return record.address.toIpStr();
            }
        }
        return "";
    }
} // namespace

TEST(DNS, buildDnsQueryWithoutRecursion) {
    // 向权威服务器查询时不请求递归：RD=0
    const auto q = WireGuard::DNS::buildDnsQuery(0x1234, "ycble.com", 2, false);
    EXPECT_EQ(q[2], 0x00); // FLAGS: RD=0
    EXPECT_EQ(q[q.size() - 4], 0x00);
    EXPECT_EQ(q[q.size() - 3], 0x02); // QTYPE=2(NS)
    // 默认仍然带 RD=1（向递归 DNS 查询）
    EXPECT_EQ(WireGuard::DNS::buildDnsQuery(0x1234, "ycble.com", 2)[2], 0x01);
}

TEST(DNS, parseDnsMessageReadsNsAnswerAndGlue) {
    // 递归 DNS 对 "NS ycble.com" 的应答：应答段一条 NS，附加段带 glue 的 A 记录（属主名是指针）
    std::vector<uint8_t> resp = WireGuard::DNS::buildDnsQuery(0x1234, "ycble.com", 2);
    // Header(12) + QNAME(1+5+1+3+1=11) + QTYPE/QCLASS(4) = 27；NS 记录 2+10=12 字节后是 RDATA
    const size_t nsNameOffset = 27 + 12;
    setHeader(resp, 0x8180, 1, 0, 1);
    appendRecord(resp, 12, 2, 86400, encodeName("JESSE.dnspod.NET")); // 属主名：问题里的域名
    const size_t additionalOffset = resp.size();
    appendRecord(resp, nsNameOffset, 1, 600, {203, 0, 113, 53}); // glue：属主名指回上面的 NS 目标名

    WireGuard::DNS::DnsMessage message{};
    ASSERT_TRUE(WireGuard::DNS::parseDnsMessage(resp, 0x1234, message));
    EXPECT_TRUE(message.isResponse);
    EXPECT_FALSE(message.authoritativeAnswer); // 递归 DNS 的应答不带 AA
    EXPECT_TRUE(message.recursionAvailable); // 递归 DNS 支持递归：RA=1
    EXPECT_EQ(message.rcode, 0);

    ASSERT_EQ(message.answers.size(), static_cast<size_t>(1));
    EXPECT_EQ(message.answers[0].type, 2);
    EXPECT_EQ(message.answers[0].name, "ycble.com"); // 解压、小写、不带结尾点
    EXPECT_EQ(message.answers[0].target, "jesse.dnspod.net");
    EXPECT_EQ(message.answers[0].ttl, 86400U);
    EXPECT_FALSE(message.answers[0].hasAddress);

    ASSERT_EQ(message.additional.size(), static_cast<size_t>(1));
    EXPECT_EQ(message.additional[0].type, 1);
    EXPECT_EQ(message.additional[0].name, "jesse.dnspod.net"); // 压缩指针解出来的名字与 NS 目标一致
    EXPECT_TRUE(message.additional[0].hasAddress);
    EXPECT_EQ(message.additional[0].address.toIpStr(), "203.0.113.53");
    EXPECT_EQ(additionalOffset, static_cast<size_t>(27 + 12 + encodeName("jesse.dnspod.net").size()));
}

TEST(DNS, parseDnsMessageReadsAuthoritativeAnswerFlags) {
    // 权威服务器的应答：QR=1 AA=1 RD=0 RA=0
    std::vector<uint8_t> resp = WireGuard::DNS::buildDnsQuery(0x0001, "ros.ycble.com", 1, false);
    setHeader(resp, 0x8400, 1);
    appendRecord(resp, 12, 1, 600, {203, 0, 113, 85});
    WireGuard::DNS::DnsMessage message{};
    ASSERT_TRUE(WireGuard::DNS::parseDnsMessage(resp, 0x0001, message));
    EXPECT_TRUE(message.authoritativeAnswer);
    EXPECT_FALSE(message.recursionAvailable); // 权威服务器不做递归：RA=0
    EXPECT_FALSE(message.truncation);
    EXPECT_EQ(firstAddressText(message, 1), "203.0.113.85");
    EXPECT_EQ(firstAddressText(message, 28), ""); // 没有 AAAA

    // AA=1 且 RCODE=3：权威服务器确认域名不存在
    setHeader(resp, 0x8583, 0);
    ASSERT_TRUE(WireGuard::DNS::parseDnsMessage(resp, 0x0001, message));
    EXPECT_TRUE(message.authoritativeAnswer);
    EXPECT_EQ(message.rcode, 3);
    EXPECT_TRUE(message.answers.empty());

    // TC=1：应答被截断，不能当完整答案用
    setHeader(resp, 0x8600, 0);
    ASSERT_TRUE(WireGuard::DNS::parseDnsMessage(resp, 0x0001, message));
    EXPECT_TRUE(message.truncation);
}

TEST(DNS, parseDnsMessageReadsIpv6AndAuthoritySection) {
    std::vector<uint8_t> resp = WireGuard::DNS::buildDnsQuery(0x0002, "ros.ycble.com", 28, false);
    std::vector<uint8_t> rdata(16, 0);
    rdata[0] = 0x24;
    rdata[15] = 0x01;
    setHeader(resp, 0x8400, 1, 1, 0);
    appendRecord(resp, 12, 28, 600, rdata);
    appendRecord(resp, 12, 6, 600, encodeName("dns.ycble.com")); // 授权段：一条没有类型的占位 SOA
    WireGuard::DNS::DnsMessage message{};
    ASSERT_TRUE(WireGuard::DNS::parseDnsMessage(resp, 0x0002, message));
    ASSERT_EQ(message.answers.size(), static_cast<size_t>(1));
    EXPECT_EQ(message.answers[0].address.family, WireGuard::IPAddress::IPv6);
    EXPECT_EQ(message.answers[0].address.ip.ipv6[0], 0x24);
    ASSERT_EQ(message.authority.size(), static_cast<size_t>(1));
    EXPECT_EQ(message.authority[0].type, 6);
    EXPECT_TRUE(message.authority[0].target.empty()); // 只有 NS/CNAME 读目标名，SOA 不解析
    EXPECT_TRUE(message.additional.empty());
}

TEST(DNS, parseDnsMessageRejectsMalformedPackets) {
    // 声称有一条应答，报文却没有记录：判为残缺
    std::vector<uint8_t> truncated = WireGuard::DNS::buildDnsQuery(0x0003, "a.b", 1);
    setHeader(truncated, 0x8400, 1);
    WireGuard::DNS::DnsMessage message{};
    EXPECT_FALSE(WireGuard::DNS::parseDnsMessage(truncated, 0x0003, message));

    // RDLENGTH 超出报文长度
    std::vector<uint8_t> badLength = WireGuard::DNS::buildDnsQuery(0x0003, "a.b", 1);
    setHeader(badLength, 0x8400, 1);
    appendRecord(badLength, 12, 1, 600, {1, 2, 3, 4});
    badLength[badLength.size() - 5] = 0x00;
    badLength[badLength.size() - 6] = 0x7F; // RDLENGTH=0x007F
    EXPECT_FALSE(WireGuard::DNS::parseDnsMessage(badLength, 0x0003, message));

    // 事务ID 不符 / 不是响应（QR=0）
    EXPECT_FALSE(WireGuard::DNS::parseDnsMessage(truncated, 0x1111, message));
    truncated[2] = 0x04;
    EXPECT_FALSE(WireGuard::DNS::parseDnsMessage(truncated, 0x0003, message));

    // 指向后面的压缩指针：不接受
    std::vector<uint8_t> loop = WireGuard::DNS::buildDnsQuery(0x0003, "a.b", 1);
    setHeader(loop, 0x8400, 1);
    loop.push_back(0xC0);
    loop.push_back(0xFF);
    EXPECT_FALSE(WireGuard::DNS::parseDnsMessage(loop, 0x0003, message));
}

TEST(DNS, parseDnsResponseRequiresSuccessRcode) {
    // NXDOMAIN：即使报文结构完整也不算取到地址
    std::vector<uint8_t> resp = WireGuard::DNS::buildDnsQuery(0x0004, "a.b", 1);
    setHeader(resp, 0x8583, 0);
    WireGuard::IPAddress out{};
    EXPECT_FALSE(WireGuard::DNS::parseDnsResponse(resp, 0x0004, 1, out));

    // A 记录的 RDLENGTH 不是 4：不是合法地址，跳过
    std::vector<uint8_t> odd = WireGuard::DNS::buildDnsQuery(0x0004, "a.b", 1);
    setHeader(odd, 0x8400, 1);
    appendRecord(odd, 12, 1, 600, {1, 2, 3});
    EXPECT_FALSE(WireGuard::DNS::parseDnsResponse(odd, 0x0004, 1, out));
}

// ===== 真实网络：DNS 服务器填域名（依赖外网） =====

TEST(DNS, LiveQueryAcceptsHostnameServer) {
    // 解析 DNS 可以填域名：先经系统解析器得到它的地址（常见的是 IPv4、IPv6 各一个），再逐个地址尝试
    const WireGuard::DNS::DnsMessage message =
        WireGuard::DNS::queryDnsServer("example.com", 1, "dns.alidns.com", true, 4000);
    EXPECT_EQ(message.rcode, 0);
    EXPECT_FALSE(firstAddressText(message, 1).empty());
    // 域名本身解析不出来：直接报错
    EXPECT_THROW(WireGuard::DNS::queryDnsServer("example.com", 1, "no-such-dns.invalid", true, 4000), std::exception);
}

// ===== 权威服务器所在 zone 的推导 =====

TEST(DnsAuthority, ZoneCandidatesWalkUpToTheRegistrableZone) {
    using WireGuard::Tools::authoritativeZoneCandidates;
    EXPECT_EQ(authoritativeZoneCandidates("ros.ycble.com"),
              std::vector<std::string>({"ros.ycble.com", "ycble.com"}));
    EXPECT_EQ(authoritativeZoneCandidates("a.b.example.com"),
              std::vector<std::string>({"a.b.example.com", "b.example.com", "example.com"}));
    // 自下而上：域名自己可能就是 zone（有自己的 NS 记录）
    EXPECT_EQ(authoritativeZoneCandidates("ycble.com"), std::vector<std::string>({"ycble.com"}));
    // 大小写与结尾点不影响；不足两个标签的没有 zone
    EXPECT_EQ(authoritativeZoneCandidates("Home.Example.COM."),
              std::vector<std::string>({"home.example.com", "example.com"}));
    EXPECT_TRUE(authoritativeZoneCandidates("localhost").empty());
    EXPECT_TRUE(authoritativeZoneCandidates("").empty());
}

// ===== 真实网络：权威直查（依赖外网） =====
//
// 不拿系统解析器交叉验证：本地路由器常对 DDNS 域名做 NAT 回流，系统结果与公网答案本来就不同。

TEST(DnsAuthority, LiveAuthoritativeAnswerIsOneOfThePublicRecords) {
    // example.com 有多条 A 记录，递归 DNS 每次应答会轮换顺序：不能按"第一条"比对，
    // 权威直查拿到的地址必须出现在公网递归 DNS 给出的记录集合里
    const WireGuard::IPAddress authoritative =
        WireGuard::Tools::sharedAuthoritativeDns().resolve("example.com", WireGuard::IPAddress::IPv4,
                                                           {"223.5.5.5", "119.29.29.29"});
    const WireGuard::DNS::DnsMessage recursive =
        WireGuard::DNS::queryDnsServer("example.com", 1, "223.5.5.5", true, 4000);
    EXPECT_EQ(authoritative.family, WireGuard::IPAddress::IPv4);
    bool listed = false;
    for (const auto &record: recursive.answers) {
        listed = listed || (record.hasAddress && record.address == authoritative);
    }
    EXPECT_TRUE(listed) << authoritative.toIpStr();
}

TEST(DnsAuthority, LiveAuthoritativeWalksUpToTheRegistrableZone) {
    // 主机名不是 zone 顶点：先问自己这一级（没有 NS），再问到 baidu.com，随后向它的权威服务器要地址；
    // www.baidu.com 还是跨 zone 的 CNAME（目标在 a.shifen.com）。权威服务器都在境内，这条用例不依赖境外线路
    const WireGuard::IPAddress address = WireGuard::Tools::sharedAuthoritativeDns().resolve(
        "www.baidu.com", WireGuard::IPAddress::IPv4, {"223.5.5.5", "119.29.29.29"});
    EXPECT_EQ(address.family, WireGuard::IPAddress::IPv4);
    EXPECT_NE(address.ip.ipv4, 0U);
    EXPECT_FALSE(WireGuard::Tools::isPrivateIpv4(address));
}

TEST(DnsAuthority, LiveAuthoritativeRejectsUnknownDomain) {
    EXPECT_THROW(WireGuard::Tools::sharedAuthoritativeDns().resolve("no-such-host.invalid",
                                                                    WireGuard::IPAddress::IPv4, {"223.5.5.5"}),
                 std::exception);
}

// ===== 真实网络：把权威服务器误当「解析DNS」填进去（依赖外网） =====
//
// 阿里云给域名 leojay.site 分配的 DNS 服务器是 dns31/dns32.hichina.com。它们是这个域名的权威服务器，
// 不是递归 DNS：问它们不归自己管的域名，一律回"域名不存在"。

TEST(DNS, LiveAuthoritativeOnlyServerCannotResolveForeignNames) {
    // 拿它当解析 DNS 去查别的域名：得不到地址
    EXPECT_THROW(WireGuard::DNS::readDomainToIpFromDnsServer("www.baidu.com", WireGuard::DNS::IPV4,
                                                             "dns31.hichina.com"),
                 std::exception);
}

TEST(DnsAuthority, LiveAuthoritativeOnlyServerMayServeAStaleZone) {
    // 更糟的情况：阿里云的权威服务器手里还留着 synology.me 的旧 zone，并以权威身份作答——
    // 说权威是 ns1/ns2.alidns.com，而那边对 Synology DDNS 的子域名一律回"不存在"。
    // 公共递归 DNS 按上级委派走（权威是 ddns-ns*.quickconnect.to），不会被带偏；直接问它才会。
    // 所以只拿它当引导去查这类域名，结果就是"域名不存在"，而不是真正的地址
    WireGuard::Tools::AuthoritativeDns dns;
    EXPECT_THROW(dns.resolve("leojay.synology.me", WireGuard::IPAddress::IPv4, {"dns31.hichina.com"}),
                 std::exception);
}

TEST(DnsAuthority, LiveDiscoveryIsNotDerailedByAuthoritativeOnlyBootstrap) {
    // 引导列表里混进一台权威服务器，哪怕它排在最前：找不到 NS 就换下一台问，不被它的"不存在"带偏
    WireGuard::Tools::AuthoritativeDns dns;
    const WireGuard::IPAddress address = WireGuard::Tools::sharedAuthoritativeDns().resolve(
        "www.baidu.com", WireGuard::IPAddress::IPv4, {"dns31.hichina.com", "223.5.5.5", "119.29.29.29"});
    EXPECT_EQ(address.family, WireGuard::IPAddress::IPv4);
    EXPECT_NE(address.ip.ipv4, 0U);
}

TEST(DnsAuthority, LiveAuthoritativeLookupReportsTheAnsweringServer) {
    // 「解析测试」的权威查询除了地址，还带回是哪台权威服务器应答的（界面上标出用的是哪个 DNS 服务）
    const WireGuard::Tools::AuthoritativeAnswer answer = WireGuard::Tools::resolvePeerDomainAuthoritative(
        "www.baidu.com", WireGuard::DnsPrefer::FORCE_IPV4, {"223.5.5.5", "119.29.29.29"});
    EXPECT_EQ(answer.address.family, WireGuard::IPAddress::IPv4);
    EXPECT_NE(answer.address.ip.ipv4, 0U);
    EXPECT_FALSE(answer.server.empty());
}
