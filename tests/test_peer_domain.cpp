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
 * 域名端点维护（tools/peer_domain.h 及 Device 中的接线）
 *
 * 两部分：
 * - 纯逻辑：isPrivateIpv4、resolvePeerDomain（解析器注入假实现）、DomainResolvePolicy、
 *   握手索引回收规则 canDropHandshakeIndex
 * - 行为：同进程两个 Device 真实握手，验证漫游与核心自愈
 *   - Hairpin 模拟路由器 NAT 回流：请求发往 h1，应答却来自 h3。对端一律漫游到应答来源
 *     （WireGuard 标准行为）；域名端点漫游到不可达地址后，重解析把它恢复为解析结果
 *   - 握手连续失联 → 核心自己重解析并恢复；宿主提醒 → 重解析并强制握手
 *
 * 行为用例只在回环地址上收发：解析器的系统解析与公网 DNS 直查都返回 127.0.0.1，
 * 端点不会指向任何真实地址。
 *
 * Created on 2026/11/28.
 * @author leojay`fu
 */

#include <gtest/gtest.h>

#include "device.h"
#include "mesh_test_util.h"
#include "tools/peer_domain.h"
#include "tools/peer_stale.h"

#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <map>
#include <memory>
#include <mutex>
#include <poll.h>
#include <stdexcept>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {
    using WireGuard::Device;
    using WireGuard::DeviceRegisterConfig;
    using WireGuard::DnsPrefer;
    using WireGuard::DnsScope;
    using WireGuard::Endpoint;
    using WireGuard::IPAddress;
    using WireGuard::PeerConfig;
    using WireGuard::PrivateKey;
    using WireGuard::PublicKey;
    using WireGuard::TimePoint;
    using WireGuard::Tools::DomainResolvePolicy;
    using WireGuard::Tools::DomainResolveReport;
    using WireGuard::Tools::DomainResolver;
    using WireGuard::Tools::AuthoritativeAnswer;
    using WireGuard::Tools::canDropHandshakeIndex;
    using WireGuard::Tools::isPrivateIpv4;
    using WireGuard::Tools::resolvePeerDomain;
    namespace mesh = wg_mesh_test;

    IPAddress ip(const char *text) {
        return WireGuard::Tools::ipAddressForIpv4(text);
    }

    IPAddress ipV6() {
        IPAddress address{};
        address.family = IPAddress::IPv6;
        address.ip.ipv6[15] = 1;
        return address;
    }

    /** 文档保留地址（RFC 5737）：当作公网地址使用，不会指向任何真实主机 */
    constexpr const char *kPublicIp = "203.0.113.10";

    /** 假解析器：不碰网络。记录每次调用的地址族与服务器，按预设返回或抛异常 */
    struct FakeResolver {
        /** answer：系统解析与直查的应答地址（行为用例传回环地址） */
        explicit FakeResolver(const char *answer = kPublicIp)
            : ipv4(ip(answer)), directAnswer(ip(answer)), authoritativeAnswer(ip(answer)) {}
        IPAddress ipv4;
        IPAddress ipv6 = ipV6();
        IPAddress directAnswer;
        IPAddress authoritativeAnswer;
        // 行为用例会在设备运行期间改动这两项（解析线程读取），故用原子量
        std::atomic<bool> ipv4Throws{false};
        std::atomic<bool> ipv6Throws{false};
        bool directThrows = false;
        /** 查询这些服务器时抛异常（模拟该 DNS 超时） */
        std::vector<std::string> directFailingServers;
        /** 这些服务器各给出自己的地址（覆盖 directAnswer）；只在解析开始前设置 */
        std::map<std::string, IPAddress> directAnswers;
        /**
         * 是否提供"权威直查"这个来源。生产环境总是提供；行为用例默认不提供，
         * 只剩系统解析一个来源时它在当前线程里查，调用次数是确定的
         */
        bool enableAuthoritative = false;
        std::atomic<bool> authoritativeThrows{false};
        /** 假装应答的权威服务器（文档保留地址）；报告里的来源名会带上它 */
        std::string authoritativeServer = "203.0.113.53";
        /** 权威直查最近一次收到的引导 DNS（逗号连接），只在解析结束后读取 */
        std::string authoritativeBootstraps;
        /** 调用记录（互斥保护）。有并发来源时顺序不确定，只断言次数或成员 */
        std::vector<std::string> calls;
        std::atomic<int> systemCalls{0};
        std::atomic<int> directCalls{0};
        std::atomic<int> authoritativeCalls{0};

        DomainResolver make() {
            DomainResolver resolver;
            // 各 lambda 把对 this 的最后一次访问留在计数上：系统解析可能在后台线程里跑，
            // 用例等到计数达标后再析构 fake 是安全的
            resolver.system = [this](const std::string &, const IPAddress::Family family) {
                IPAddress answer;
                bool fails = false;
                {
                    const std::lock_guard<std::mutex> lock(mutex);
                    calls.push_back(family == IPAddress::IPv4 ? "system:v4" : "system:v6");
                    fails = family == IPAddress::IPv4 ? ipv4Throws.load() : ipv6Throws.load();
                    answer = family == IPAddress::IPv4 ? ipv4 : ipv6;
                }
                systemCalls.fetch_add(1);
                if (fails) {
                    throw std::runtime_error("v4/v6 fail");
                }
                return answer;
            };
            resolver.direct = [this](const std::string &, const IPAddress::Family, const std::string &server) {
                IPAddress answer;
                bool fails = false;
                {
                    const std::lock_guard<std::mutex> lock(mutex);
                    calls.push_back("direct:" + server);
                    fails = directThrows || std::find(directFailingServers.begin(), directFailingServers.end(), server) !=
                                                 directFailingServers.end();
                    const auto it = directAnswers.find(server);
                    answer = it == directAnswers.end() ? directAnswer : it->second;
                }
                directCalls.fetch_add(1);
                if (fails) {
                    throw std::runtime_error("direct fail");
                }
                return answer;
            };
            if (enableAuthoritative) {
                resolver.authoritative = [this](const std::string &, const IPAddress::Family family,
                                                 const std::vector<std::string> &bootstrapServers) {
                    bool fails = false;
                    {
                        const std::lock_guard<std::mutex> lock(mutex);
                        calls.push_back(family == IPAddress::IPv4 ? "authoritative:v4" : "authoritative:v6");
                        fails = authoritativeThrows.load();
                        std::string joined;
                        for (const auto &server: bootstrapServers) {
                            joined += joined.empty() ? "" : ",";
                            joined += server;
                        }
                        authoritativeBootstraps = joined;
                    }
                    authoritativeCalls.fetch_add(1);
                    if (fails) {
                        throw std::runtime_error("authoritative fail");
                    }
                    return AuthoritativeAnswer{authoritativeAnswer, authoritativeServer};
                };
            }
            resolver.publicServers = {"223.5.5.5", "119.29.29.29"};
            return resolver;
        }

        /** 调用记录里是否有这一条（只在各来源都跑完后读取） */
        bool called(const std::string &call) const {
            const std::lock_guard<std::mutex> lock(mutex);
            return std::find(calls.begin(), calls.end(), call) != calls.end();
        }

    private:
        mutable std::mutex mutex;
    };

    /**
     * 等后台的系统解析调用达到 expected 次
     * 直查来源先出了结果时没人等它，但它的 lambda 还在用 fake：必须等它跑完才能析构
     */
    bool systemCallsSettled(FakeResolver &fake, const int expected) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (fake.systemCalls.load() < expected && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        return fake.systemCalls.load() == expected;
    }

    // ================= 纯逻辑：解析策略 =================

    TEST(PeerDomainTest, IsPrivateIpv4) {
        EXPECT_TRUE(isPrivateIpv4(ip("10.3.3.2")));
        EXPECT_TRUE(isPrivateIpv4(ip("127.0.0.1")));
        EXPECT_TRUE(isPrivateIpv4(ip("169.254.1.1")));
        EXPECT_TRUE(isPrivateIpv4(ip("172.16.0.1")));
        EXPECT_TRUE(isPrivateIpv4(ip("172.31.255.255")));
        EXPECT_TRUE(isPrivateIpv4(ip("192.168.1.1")));

        EXPECT_FALSE(isPrivateIpv4(ip("172.32.0.1"))); // 172.32 不在 172.16~31 内
        EXPECT_FALSE(isPrivateIpv4(ip("172.15.0.1")));
        EXPECT_FALSE(isPrivateIpv4(ip("8.8.8.8")));
        EXPECT_FALSE(isPrivateIpv4(ip(kPublicIp)));
        // IPv6 不参与私网判定（低 32 位恰好是 10.0.0.1 也不算）
        IPAddress v6 = ipV6();
        v6.ip.ipv6[12] = 10;
        EXPECT_FALSE(isPrivateIpv4(v6));
    }

    TEST(PeerDomainTest, PreferIpv4UsesSystemIpv4First) {
        FakeResolver fake;
        EXPECT_EQ(resolvePeerDomain("peer.test", DnsPrefer::PREFER_IPV4, DnsScope::PREFER_WAN, fake.make()).toIpStr(),
                  kPublicIp);
        EXPECT_EQ(fake.calls, std::vector<std::string>({"system:v4"}));
    }

    TEST(PeerDomainTest, PreferIpv4FallsBackToIpv6) {
        FakeResolver fake;
        fake.ipv4Throws = true;
        EXPECT_EQ(resolvePeerDomain("peer.test", DnsPrefer::PREFER_IPV4, DnsScope::PREFER_WAN, fake.make()).family,
                  IPAddress::IPv6);
        EXPECT_EQ(fake.calls.size(), static_cast<size_t>(2));
    }

    TEST(PeerDomainTest, ForceIpv4DoesNotFallBack) {
        FakeResolver fake;
        fake.ipv4Throws = true;
        EXPECT_THROW(resolvePeerDomain("peer.test", DnsPrefer::FORCE_IPV4, DnsScope::PREFER_WAN, fake.make()),
                     std::runtime_error);
        EXPECT_EQ(fake.calls, std::vector<std::string>({"system:v4"}));
    }

    TEST(PeerDomainTest, PreferIpv6FallsBackToIpv4) {
        FakeResolver fake;
        fake.ipv6Throws = true;
        EXPECT_EQ(resolvePeerDomain("peer.test", DnsPrefer::PREFER_IPV6, DnsScope::PREFER_WAN, fake.make()).family,
                  IPAddress::IPv4);
    }

    TEST(PeerDomainTest, ForceIpv6DoesNotFallBack) {
        FakeResolver fake;
        fake.ipv6Throws = true;
        EXPECT_THROW(resolvePeerDomain("peer.test", DnsPrefer::FORCE_IPV6, DnsScope::PREFER_WAN, fake.make()),
                     std::runtime_error);
    }

    TEST(PeerDomainTest, PrivateAnswerIsReplacedByPublicDns) {
        // 路由器 DNS 把自家域名解析成内网地址（NAT 回流）：向公网 DNS 直查拿广域网地址
        FakeResolver fake;
        fake.ipv4 = ip("10.3.3.2");
        fake.directAnswer = ip(kPublicIp);
        EXPECT_EQ(resolvePeerDomain("peer.test", DnsPrefer::PREFER_IPV4, DnsScope::PREFER_WAN, fake.make()).toIpStr(),
                  kPublicIp);
        EXPECT_EQ(fake.calls, std::vector<std::string>({"system:v4", "direct:223.5.5.5"}));
    }

    TEST(PeerDomainTest, PrivateAnswerIsKeptWhenScopeIsLocal) {
        FakeResolver fake;
        fake.ipv4 = ip("10.3.3.2");
        EXPECT_EQ(resolvePeerDomain("peer.test", DnsPrefer::PREFER_IPV4, DnsScope::PREFER_LOCAL, fake.make()).toIpStr(),
                  "10.3.3.2");
        EXPECT_EQ(fake.directCalls.load(), 0);
    }

    TEST(PeerDomainTest, PublicAnswerSkipsDirectQuery) {
        FakeResolver fake;
        resolvePeerDomain("peer.test", DnsPrefer::PREFER_IPV4, DnsScope::PREFER_WAN, fake.make());
        EXPECT_EQ(fake.directCalls.load(), 0);
    }

    TEST(PeerDomainTest, NextPublicDnsIsTriedWhenFirstFails) {
        FakeResolver fake;
        fake.ipv4 = ip("10.3.3.2");
        fake.directFailingServers = {"223.5.5.5"};
        EXPECT_EQ(resolvePeerDomain("peer.test", DnsPrefer::PREFER_IPV4, DnsScope::PREFER_WAN, fake.make()).toIpStr(),
                  kPublicIp);
        EXPECT_EQ(fake.calls, std::vector<std::string>({"system:v4", "direct:223.5.5.5", "direct:119.29.29.29"}));
    }

    TEST(PeerDomainTest, SystemAnswerIsKeptWhenAllPublicDnsFail) {
        // 纯内网域名：公网 DNS 查不到，保留系统解析结果（行为向后兼容）
        FakeResolver fake;
        fake.ipv4 = ip("10.3.3.2");
        fake.directThrows = true;
        EXPECT_EQ(resolvePeerDomain("peer.test", DnsPrefer::PREFER_IPV4, DnsScope::PREFER_WAN, fake.make()).toIpStr(),
                  "10.3.3.2");
        EXPECT_EQ(fake.directCalls.load(), 2);
    }

    TEST(PeerDomainTest, Ipv6AnswerSkipsDirectQuery) {
        // 范围处理只针对私网 IPv4：IPv6 结果不查公网 DNS
        FakeResolver fake;
        EXPECT_EQ(resolvePeerDomain("peer.test", DnsPrefer::FORCE_IPV6, DnsScope::PREFER_WAN, fake.make()).family,
                  IPAddress::IPv6);
        EXPECT_EQ(fake.directCalls.load(), 0);
    }

    // ================= 纯逻辑：多个来源的选用（只看解析是否成功） =================
    //
    // 有直查来源（配置的 DNS、权威）时系统解析在后台线程里跑：各用例结束时用
    // systemCallsSettled 等它跑完，再析构 fake。

    TEST(PeerDomainTest, ConfiguredDnsAnswerIsUsedBeforeSystem) {
        // 填写的 DNS 一返回地址就用它，系统解析器给出的是另一个地址也不管
        FakeResolver fake;
        DomainResolver resolver = fake.make();
        resolver.dnsServers = {"198.51.100.1"};
        fake.directAnswers = {{"198.51.100.1", ip("203.0.113.20")}};
        DomainResolveReport report;
        EXPECT_EQ(resolvePeerDomain("peer.test", DnsPrefer::PREFER_IPV4, DnsScope::PREFER_WAN, resolver, report).toIpStr(),
                  "203.0.113.20");
        EXPECT_EQ(report.source, "配置DNS(198.51.100.1)");
        EXPECT_TRUE(report.failures.empty());
        EXPECT_TRUE(fake.called("direct:198.51.100.1"));
        ASSERT_TRUE(systemCallsSettled(fake, 1)); // 系统解析器同时也在查，只是没被采用
    }

    TEST(PeerDomainTest, NextConfiguredDnsIsUsedWhenFirstOneFails) {
        // 第一台填写的 DNS 查询失败：按填写顺序换下一台，仍先于权威与系统
        FakeResolver fake;
        DomainResolver resolver = fake.make();
        resolver.dnsServers = {"198.51.100.1", "198.51.100.2"};
        fake.directFailingServers = {"198.51.100.1"};
        DomainResolveReport report;
        EXPECT_EQ(resolvePeerDomain("peer.test", DnsPrefer::PREFER_IPV4, DnsScope::PREFER_WAN, resolver, report).toIpStr(),
                  kPublicIp);
        EXPECT_EQ(report.source, "配置DNS(198.51.100.2)");
        ASSERT_EQ(report.failures.size(), static_cast<size_t>(1));
        EXPECT_EQ(report.failures[0], "配置DNS(198.51.100.1)：direct fail");
        ASSERT_TRUE(systemCallsSettled(fake, 1));
    }

    TEST(PeerDomainTest, AuthoritativeAnswerIsUsedWhenNoDnsConfigured) {
        // 没有填 DNS：权威服务器的答案优先于系统解析器；两者不同时把系统的答案记下来备查
        DomainResolver resolver;
        resolver.system = [](const std::string &, const IPAddress::Family) {
            return ip(kPublicIp); // 系统解析器的缓存：旧地址
        };
        resolver.authoritative = [](const std::string &, const IPAddress::Family,
                                   const std::vector<std::string> &) {
            // 权威：新地址；顺带报出是哪台权威服务器应答的
            return AuthoritativeAnswer{ip("203.0.113.30"), "203.0.113.53"};
        };
        DomainResolveReport report;
        EXPECT_EQ(resolvePeerDomain("peer.test", DnsPrefer::PREFER_IPV4, DnsScope::PREFER_WAN, resolver, report).toIpStr(),
                  "203.0.113.30");
        // 报告里的来源名带上应答的服务器：界面和日志据此标出「用的是哪个 DNS 服务」
        EXPECT_EQ(report.source, "权威(203.0.113.53)");
        EXPECT_EQ(report.others, std::vector<std::string>({"系统=203.0.113.10"}));
        EXPECT_TRUE(report.failures.empty());
    }

    TEST(PeerDomainTest, ConfiguredDnsFailureFallsBackToAuthoritative) {
        FakeResolver fake;
        fake.enableAuthoritative = true;
        fake.directThrows = true;
        fake.authoritativeAnswer = ip("203.0.113.30");
        DomainResolver resolver = fake.make();
        resolver.dnsServers = {"198.51.100.1"};
        DomainResolveReport report;
        EXPECT_EQ(resolvePeerDomain("peer.test", DnsPrefer::PREFER_IPV4, DnsScope::PREFER_WAN, resolver, report).toIpStr(),
                  "203.0.113.30");
        EXPECT_EQ(report.source, "权威(203.0.113.53)");
        ASSERT_EQ(report.failures.size(), static_cast<size_t>(1));
        EXPECT_EQ(fake.authoritativeCalls.load(), 1);
        ASSERT_TRUE(systemCallsSettled(fake, 1));
    }

    TEST(PeerDomainTest, SystemAnswerIsUsedWhenDirectSourcesAllFail) {
        // 配置的 DNS 与权威都查不到（如纯内网域名）：退回系统解析器，行为与原先一致
        FakeResolver fake;
        fake.enableAuthoritative = true;
        fake.directThrows = true;
        fake.authoritativeThrows = true;
        DomainResolver resolver = fake.make();
        resolver.dnsServers = {"198.51.100.1"};
        DomainResolveReport report;
        EXPECT_EQ(resolvePeerDomain("peer.test", DnsPrefer::PREFER_IPV4, DnsScope::PREFER_WAN, resolver, report).toIpStr(),
                  kPublicIp);
        EXPECT_EQ(report.source, "系统");
        ASSERT_EQ(report.failures.size(), static_cast<size_t>(2));
        EXPECT_EQ(fake.systemCalls.load(), 1);
    }

    TEST(PeerDomainTest, AllSourcesFailingThrows) {
        FakeResolver fake;
        fake.enableAuthoritative = true;
        fake.directThrows = true;
        fake.authoritativeThrows = true;
        fake.ipv4Throws = true;
        fake.ipv6Throws = true;
        DomainResolver resolver = fake.make();
        resolver.dnsServers = {"198.51.100.1"};
        DomainResolveReport report;
        EXPECT_THROW(resolvePeerDomain("peer.test", DnsPrefer::PREFER_IPV4, DnsScope::PREFER_WAN, resolver, report),
                     std::runtime_error);
        EXPECT_EQ(fake.systemCalls.load(), 2); // IPv4、IPv6 各试一次
    }

    TEST(PeerDomainTest, AuthoritativeIsBootstrappedByPublicServersThenConfiguredDns) {
        // 发现权威服务器要查 NS：先问公共递归 DNS，用户填的放最后。
        // 用户填的可能是台权威服务器，答案不可靠（实测阿里云的 dns31.hichina.com 留着 synology.me 的旧 zone）
        FakeResolver fake;
        fake.enableAuthoritative = true;
        DomainResolver resolver = fake.make();
        resolver.dnsServers = {"198.51.100.1"};
        resolvePeerDomain("peer.test", DnsPrefer::PREFER_IPV4, DnsScope::PREFER_WAN, resolver);
        EXPECT_EQ(fake.authoritativeBootstraps, "223.5.5.5,119.29.29.29,198.51.100.1");
        ASSERT_TRUE(systemCallsSettled(fake, 1));
    }

    TEST(PeerDomainTest, AddressFamilyPreferenceAppliesToDirectSources) {
        // 偏好对直查来源同样生效：优先 IPv6 时先向权威要 IPv6，成功就不问 IPv4
        FakeResolver fake;
        fake.enableAuthoritative = true;
        DomainResolver resolver = fake.make();
        resolvePeerDomain("peer.test", DnsPrefer::PREFER_IPV6, DnsScope::PREFER_WAN, resolver);
        EXPECT_TRUE(fake.called("authoritative:v6"));
        EXPECT_FALSE(fake.called("authoritative:v4"));
        EXPECT_EQ(fake.authoritativeCalls.load(), 1);
        ASSERT_TRUE(systemCallsSettled(fake, 1)); // 系统解析器同样只要了 IPv6
    }

    TEST(PeerDomainTest, PreferLocalKeepsSystemAnswerBeforeDirectSources) {
        // "优先本地"：系统（本地）解析的结果排最前，与直查来源加入之前的行为一致——
        // 在家时路由器 DNS 对自家域名返回内网地址，选这个范围的用户要的就是它。
        // 直查来源给出的是公网地址：不等它们跑完，记下来备查
        DomainResolver resolver;
        resolver.system = [](const std::string &, const IPAddress::Family) {
            // 让本地解析比直查慢一点：核对记录时直查来源肯定已经出结果
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            return ip("10.3.3.2");
        };
        resolver.direct = [](const std::string &, const IPAddress::Family, const std::string &) {
            return ip("203.0.113.20");
        };
        resolver.authoritative = [](const std::string &, const IPAddress::Family,
                                    const std::vector<std::string> &) {
            return AuthoritativeAnswer{ip("203.0.113.30"), ""};
        };
        resolver.dnsServers = {"198.51.100.1"};
        resolver.publicServers = {"223.5.5.5", "119.29.29.29"};
        DomainResolveReport report;
        EXPECT_EQ(resolvePeerDomain("peer.test", DnsPrefer::PREFER_IPV4, DnsScope::PREFER_LOCAL, resolver, report).toIpStr(),
                  "10.3.3.2");
        EXPECT_EQ(report.source, "系统");
        EXPECT_FALSE(report.note.empty());
        EXPECT_EQ(report.others,
                  std::vector<std::string>({"配置DNS(198.51.100.1)=203.0.113.20", "权威=203.0.113.30"}));
        EXPECT_TRUE(report.failures.empty());
    }

    TEST(PeerDomainTest, PreferLocalFallsBackToDirectSourcesWhenSystemFails) {
        // 系统解析不通（切网瞬间，或 VPN 的 DNS 要经过不通的隧道）：才轮到直查来源，顺序不变
        FakeResolver fake;
        fake.enableAuthoritative = true;
        fake.ipv4Throws = true;
        fake.ipv6Throws = true;
        DomainResolver resolver = fake.make();
        resolver.dnsServers = {"198.51.100.1"};
        DomainResolveReport report;
        EXPECT_EQ(resolvePeerDomain("peer.test", DnsPrefer::PREFER_IPV4, DnsScope::PREFER_LOCAL, resolver, report).toIpStr(),
                  kPublicIp);
        EXPECT_EQ(report.source, "配置DNS(198.51.100.1)");
        ASSERT_EQ(report.failures.size(), static_cast<size_t>(1));
        EXPECT_EQ(fake.systemCalls.load(), 2); // IPv4、IPv6 各试一次
    }

    TEST(PeerDomainTest, PrivateAnswerFromConfiguredDnsDependsOnScope) {
        // 填写的 DNS 返回内网地址（路由器 NAT 回流的典型答案）：
        // 优先广域网 → 改用公网 DNS 的地址；优先本地 → 保留它
        FakeResolver fake;
        DomainResolver resolver = fake.make();
        resolver.dnsServers = {"198.51.100.1"};
        fake.directAnswers = {{"198.51.100.1", ip("10.3.3.2")}};
        DomainResolveReport report;
        EXPECT_EQ(resolvePeerDomain("peer.test", DnsPrefer::PREFER_IPV4, DnsScope::PREFER_WAN, resolver, report).toIpStr(),
                  kPublicIp);
        EXPECT_EQ(report.source, "公网DNS(223.5.5.5)");
        EXPECT_FALSE(report.note.empty());
        bool recorded = false;
        for (const auto &other: report.others) {
            recorded = recorded || other == "配置DNS(198.51.100.1)=10.3.3.2";
        }
        EXPECT_TRUE(recorded);
        ASSERT_TRUE(systemCallsSettled(fake, 1));

        // 优先本地：本地（系统）解析的结果排最前，配置的 DNS 的内网地址不参与选用
        EXPECT_EQ(resolvePeerDomain("peer.test", DnsPrefer::PREFER_IPV4, DnsScope::PREFER_LOCAL, resolver, report).toIpStr(),
                  kPublicIp);
        EXPECT_EQ(report.source, "系统");
        ASSERT_TRUE(systemCallsSettled(fake, 2));

        // 优先本地且系统解析不通：退到配置的 DNS，它给的内网地址原样保留，不改查公网 DNS
        fake.ipv4Throws = true;
        fake.ipv6Throws = true;
        EXPECT_EQ(resolvePeerDomain("peer.test", DnsPrefer::PREFER_IPV4, DnsScope::PREFER_LOCAL, resolver, report).toIpStr(),
                  "10.3.3.2");
        EXPECT_EQ(report.source, "配置DNS(198.51.100.1)");
        ASSERT_TRUE(systemCallsSettled(fake, 4));
    }

    TEST(PeerDomainTest, SlowSystemResolverDoesNotDelayDirectAnswer) {
        // 系统解析器迟迟不回（隧道不通时经 VPN 的 DNS 就会这样）：直查一有结果就返回，不等它
        const std::shared_ptr<std::atomic<int> > systemCalls = std::make_shared<std::atomic<int> >(0);
        DomainResolver resolver;
        resolver.system = [systemCalls](const std::string &, const IPAddress::Family) {
            std::this_thread::sleep_for(std::chrono::milliseconds(400));
            systemCalls->fetch_add(1);
            return ip(kPublicIp);
        };
        resolver.authoritative = [](const std::string &, const IPAddress::Family, const std::vector<std::string> &) {
            return AuthoritativeAnswer{ip("203.0.113.30"), ""};
        };
        DomainResolveReport report;
        const auto start = std::chrono::steady_clock::now();
        EXPECT_EQ(resolvePeerDomain("peer.test", DnsPrefer::PREFER_IPV4, DnsScope::PREFER_WAN, resolver, report).toIpStr(),
                  "203.0.113.30");
        const auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                                   std::chrono::steady_clock::now() - start).count();
        EXPECT_LT(elapsedMs, 300);
        EXPECT_EQ(report.source, "权威");
    }

    // ================= 纯逻辑：触发策略 =================

    constexpr TimePoint kBase = TimePoint{} + std::chrono::hours(1);

    TimePoint at(const long long seconds) {
        return kBase + std::chrono::seconds(seconds);
    }

    TEST(PeerDomainPolicyTest, StaleHandshakeNeedsThreeMisses) {
        DomainResolvePolicy policy;
        policy.noteHandshakeSent();
        policy.noteHandshakeSent();
        EXPECT_FALSE(policy.shouldResolveForStaleHandshake(at(0)));
        // 第三次握手请求发出仍无成功握手：从未重解析过，立即触发
        policy.noteHandshakeSent();
        EXPECT_TRUE(policy.shouldResolveForStaleHandshake(at(0)));
    }

    TEST(PeerDomainPolicyTest, StaleHandshakeBacksOffAndCaps) {
        DomainResolvePolicy policy;
        for (int i = 0; i < 3; ++i) {
            policy.noteHandshakeSent();
        }
        EXPECT_TRUE(policy.shouldResolveForStaleHandshake(at(0)));
        policy.noteResolveIssued(at(0));

        // 每轮：三次失配后，要等当前间隔过去才再次触发；间隔逐次翻倍到上限 300s
        long long now = 0;
        long long gap = 60;
        for (const long long expected: {60LL, 120LL, 240LL, 300LL, 300LL}) {
            EXPECT_EQ(gap, expected);
            for (int i = 0; i < 3; ++i) {
                policy.noteHandshakeSent();
            }
            EXPECT_FALSE(policy.shouldResolveForStaleHandshake(at(now + gap - 1)));
            EXPECT_TRUE(policy.shouldResolveForStaleHandshake(at(now + gap)));
            now += gap;
            policy.noteResolveIssued(at(now));
            gap = std::min(gap * 2, 300LL);
        }
    }

    TEST(PeerDomainPolicyTest, HandshakeOkResetsMissesAndGap) {
        DomainResolvePolicy policy;
        for (int i = 0; i < 3; ++i) {
            policy.noteHandshakeSent();
        }
        policy.noteResolveIssued(at(0));
        EXPECT_FALSE(policy.shouldResolveForStaleHandshake(at(1000))); // 失配已清零：两次以内不触发
        policy.noteHandshakeSent();
        policy.noteHandshakeSent();
        EXPECT_FALSE(policy.shouldResolveForStaleHandshake(at(1000)));
        // 握手成功把间隔复位为起始值（下一次翻倍后 60s）
        policy.noteHandshakeOk();
        for (int i = 0; i < 3; ++i) {
            policy.noteHandshakeSent();
        }
        EXPECT_FALSE(policy.shouldResolveForStaleHandshake(at(29)));
        EXPECT_TRUE(policy.shouldResolveForStaleHandshake(at(30)));
    }

    // ================= 纯逻辑：握手索引回收规则 =================

    TEST(HandshakeIndexTest, ActivePeerIsNeverDropped) {
        // 对端活跃（失联窗口内有入站）：会话仍在用，刚发过握手也不回收
        EXPECT_FALSE(canDropHandshakeIndex(at(1000), at(1000), at(1000)));
        EXPECT_FALSE(canDropHandshakeIndex(at(1000), at(1000 - 120), at(0)));
    }

    TEST(HandshakeIndexTest, StalePeerKeepsIndexOfRecentHandshake) {
        // 对端失联：刚发出的握手（心跳线程同一轮里发的）登记的索引必须留给应答
        EXPECT_FALSE(canDropHandshakeIndex(at(1000), at(500), at(1000)));
        EXPECT_FALSE(canDropHandshakeIndex(at(1000), at(500), at(1000 - 15)));
    }

    TEST(HandshakeIndexTest, StalePeerDropsIndexAfterReplyGrace) {
        // 握手发出超过宽限仍无应答：这次握手没有回音，索引回收
        EXPECT_TRUE(canDropHandshakeIndex(at(1000), at(500), at(1000 - 15 - 1)));
        EXPECT_TRUE(canDropHandshakeIndex(at(1000), at(500), at(0)));
    }

    TEST(PeerDomainPolicyTest, ResolveIssuedResetsMisses) {
        // 重解析后地址没变（服务端真的不可达）：要重新累计三次失配才可能再触发
        DomainResolvePolicy policy;
        for (int i = 0; i < 5; ++i) {
            policy.noteHandshakeSent();
        }
        policy.noteResolveIssued(at(0));
        policy.noteHandshakeSent();
        policy.noteHandshakeSent();
        EXPECT_FALSE(policy.shouldResolveForStaleHandshake(at(1000)));
        policy.noteHandshakeSent();
        EXPECT_TRUE(policy.shouldResolveForStaleHandshake(at(1000)));
    }

    // ================= 行为：真实握手下的端点裁决 =================

    /**
     * NAT 回流模拟器
     *
     *   Client ──→ h1（客户端配置的"公网地址"）──[h2]──→ Server
     *   Client ←──[h3 或 h1]（客户端看到的应答来源）←──[h2]←── Server
     *
     * 对客户端来说：请求发往 h1，应答却来自 h3——与"在家向路由器公网地址发起握手、
     * 应答来源是路由器内网地址"同构。两个开关组合出两种网络形态：
     * - 在家（hairpin=true）：应答来自 h3，客户端漫游到 h3；replySourceForwards=true 时
     *   h3 也把包转发给服务端——漫游到内网地址后数据照常可用
     * - 离家（hairpin=false）：应答直接从 h1 发回，h3 成了黑洞——漫游到的内网地址不可达
     */
    struct Hairpin {
        int h1 = -1;
        int h2 = -1;
        int h3 = -1;
        uint16_t publicPort = 0;
        uint16_t serverPort = 0;
        /** false = h1 收到的包直接丢弃（黑洞）：客户端自己发起的握手永远没有应答 */
        bool forward = true;
        /** true = 服务端的应答从 h3 发回（来源与客户端请求的 h1 不同）；false = 从 h1 发回 */
        std::atomic<bool> hairpin{true};
        /** true = h3 把收到的包转发给服务端（内网地址可达）；false = 丢弃只计数 */
        std::atomic<bool> replySourceForwards{false};
        sockaddr_in client{};
        bool clientKnown = false; // 仅 loop 线程读写
        std::atomic<int> clientToForwarder{0}; // h1 收到客户端的数据报
        std::atomic<int> clientToReplySource{0}; // h3 收到数据报 = 客户端把包发给了应答来源
        std::atomic<bool> stopping{false};
        std::thread worker;

        static sockaddr_in loopback(const uint16_t port, const uint32_t addr = INADDR_LOOPBACK) {
            sockaddr_in address{};
            address.sin_family = AF_INET;
            address.sin_addr.s_addr = htonl(addr);
            address.sin_port = htons(port);
            return address;
        }

        /** 绑定回环地址的系统分配端口；失败返回 -1 */
        static int openLoopback(uint16_t &port, const uint32_t addr = INADDR_LOOPBACK) {
            const int fd = socket(AF_INET, SOCK_DGRAM, 0);
            if (fd < 0) {
                return -1;
            }
            sockaddr_in address = loopback(0, addr);
            if (bind(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) < 0) {
                ::close(fd); // 成员 close() 遮蔽了系统的 close：显式限定全局作用域
                return -1;
            }
            socklen_t len = sizeof(address);
            if (getsockname(fd, reinterpret_cast<sockaddr *>(&address), &len) < 0) {
                ::close(fd);
                return -1;
            }
            port = ntohs(address.sin_port);
            return fd;
        }

        /** h1、h2 绑 127.0.0.1（当作"公网地址"，解析结果就是它）；h3 绑 127.0.0.2（当作"内网地址"） */
        bool open() {
            uint16_t unused = 0;
            h1 = openLoopback(publicPort);
            h2 = openLoopback(unused);
            h3 = openLoopback(unused, INADDR_LOOPBACK + 1);
            return h1 >= 0 && h2 >= 0 && h3 >= 0;
        }

        void run(const uint16_t sPort) {
            serverPort = sPort;
            worker = std::thread([this] { loop(); });
        }

        void loop() {
            std::vector<uint8_t> buf(65536);
            while (!stopping.load(std::memory_order_acquire)) {
                pollfd fds[3] = {{h1, POLLIN, 0}, {h2, POLLIN, 0}, {h3, POLLIN, 0}};
                if (poll(fds, 3, 50) <= 0) {
                    continue;
                }
                sockaddr_in from{};
                socklen_t fromLen = sizeof(from);
                if (fds[0].revents & POLLIN) {
                    const auto n = recvfrom(h1, buf.data(), buf.size(), 0, reinterpret_cast<sockaddr *>(&from),
                                            &fromLen);
                    if (n <= 0) {
                        continue;
                    }
                    clientToForwarder.fetch_add(1);
                    if (!clientKnown) {
                        client = from;
                        clientKnown = true;
                    }
                    if (forward) {
                        const auto to = loopback(serverPort);
                        sendto(h2, buf.data(), static_cast<size_t>(n), 0, reinterpret_cast<const sockaddr *>(&to),
                               sizeof(to));
                    }
                }
                if (fds[1].revents & POLLIN) {
                    const auto n = recvfrom(h2, buf.data(), buf.size(), 0, reinterpret_cast<sockaddr *>(&from),
                                            &fromLen);
                    if (n <= 0 || !clientKnown) {
                        continue;
                    }
                    // 应答换一个套接字发回：在家时客户端看到的来源是 h3，不是它请求的 h1；
                    // 离家后路由器不再做 NAT 回流，应答直接从 h1 回来
                    const int out = hairpin.load(std::memory_order_acquire) ? h3 : h1;
                    sendto(out, buf.data(), static_cast<size_t>(n), 0, reinterpret_cast<const sockaddr *>(&client),
                           sizeof(client));
                }
                if (fds[2].revents & POLLIN) {
                    const auto n = recvfrom(h3, buf.data(), buf.size(), 0, reinterpret_cast<sockaddr *>(&from),
                                            &fromLen);
                    if (n <= 0) {
                        continue;
                    }
                    clientToReplySource.fetch_add(1);
                    if (replySourceForwards.load(std::memory_order_acquire)) {
                        const auto to = loopback(serverPort);
                        sendto(h2, buf.data(), static_cast<size_t>(n), 0, reinterpret_cast<const sockaddr *>(&to),
                               sizeof(to));
                    }
                }
            }
        }

        void close() {
            stopping.store(true, std::memory_order_release);
            if (worker.joinable()) {
                worker.join();
            }
            if (h1 >= 0) {
                ::close(h1);
                h1 = -1;
            }
            if (h2 >= 0) {
                ::close(h2);
                h2 = -1;
            }
            if (h3 >= 0) {
                ::close(h3);
                h3 = -1;
            }
        }
    };

    /** 同进程两个 Device：Client(10.0.0.2) ↔ Server(10.0.0.1)，端口全部由系统分配 */
    struct Pair {
        PrivateKey skC{}, skS{};
        PublicKey pkC{}, pkS{};
        mesh::FakeTun tunC, tunS;
        mesh::NodeCtx client, server;

        /** 先生成密钥：Peer 配置要用到对端公钥 */
        void genKeys() {
            mesh::genKeyPair(skC, pkC);
            mesh::genKeyPair(skS, pkS);
        }

        /** 客户端的 Peer：端点 127.0.0.1:port，可带域名 */
        static PeerConfig clientPeer(const PublicKey &serverPk, const uint16_t port, const char *domain) {
            PeerConfig peer{};
            peer.public_key = serverPk;
            peer.endpoint.address = ip("127.0.0.1");
            peer.endpoint.port = port;
            peer.allowedIps.push_back({ip("10.0.0.0"), 24});
            peer.keepaliveInterval = 15;
            if (domain != nullptr) {
                peer.domain = domain;
            }
            return peer;
        }

        /** 服务端的 Peer：无端点，真实地址由对端握手包学习；不主动发 keepalive */
        static PeerConfig passivePeer(const PublicKey &clientPk) {
            PeerConfig peer{};
            peer.public_key = clientPk;
            peer.allowedIps.push_back({ip(mesh::kClientATunIp), 32});
            peer.keepaliveInterval = 0;
            return peer;
        }

        /** 构建服务端并初始化 socket（不启动线程）：之后 serverPort() 可用 */
        void initServer(const PeerConfig &sPeer, const std::shared_ptr<IPAddress> &serverBind = nullptr) {
            DeviceRegisterConfig drcS{};
            drcS.client.device_name = "pd-server";
            drcS.client.private_key = skS;
            drcS.client.bind_address = serverBind;
            drcS.peers.push_back(sPeer);

            server.device = std::make_unique<Device>(drcS);
            mesh::MeshEnv::wireStreamLog(server);

            tunS.create();
            server.testFd = tunS.sv[0];
            server.device->initSocketStart([](int &) {});
        }

        /** 构建客户端并初始化 socket（不启动线程）：之后还能调整端点、注入解析器 */
        void initClient(const PeerConfig &cPeer) {
            DeviceRegisterConfig drcC{};
            drcC.client.device_name = "pd-client";
            drcC.client.private_key = skC;
            drcC.peers.push_back(cPeer);

            client.device = std::make_unique<Device>(drcC);
            mesh::MeshEnv::wireStreamLog(client);

            tunC.create();
            client.testFd = tunC.sv[0];
            client.device->initSocketStart([](int &) {});
        }

        /** 构建两个设备并初始化 socket（不启动线程） */
        void init(const PeerConfig &cPeer, const PeerConfig &sPeer,
                  const std::shared_ptr<IPAddress> &serverBind = nullptr) {
            initServer(sPeer, serverBind);
            initClient(cPeer);
        }

        void run() {
            server.device->start(static_cast<uint32_t>(tunS.sv[1]));
            client.device->start(static_cast<uint32_t>(tunC.sv[1]));
        }

        uint16_t serverPort() const {
            return static_cast<uint16_t>(server.device->localPort());
        }

        void stop() {
            if (server.device) {
                server.device->close();
            }
            if (client.device) {
                client.device->close();
            }
            server.device.reset();
            client.device.reset();
            tunS.closeAll();
            tunC.closeAll();
        }
    };

    template <typename Pred>
    bool waitUntil(Pred pred, const int timeoutMs) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
        while (std::chrono::steady_clock::now() < deadline) {
            if (pred()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        return pred();
    }

    /** 向 client tun 注入 echo request，返回它是否到达 server tun；到达时经 request 带回收到的包 */
    bool echoRequestReachesServer(Pair &pair, const int timeoutMs, std::vector<uint8_t> &request) {
        mesh::drainTun(pair.server.testFd);
        mesh::injectPacket(pair.client.testFd,
                          mesh::buildIcmpEcho(mesh::kClientATunIp, mesh::kServerTunIp, 8, 1, 1, 32));
        request.clear();
        if (!mesh::recvPacket(pair.server.testFd, request, timeoutMs)) {
            return false;
        }
        return mesh::dstIs(request, mesh::kServerTunIp) && request[mesh::kIcmpOffset] == 8;
    }

    bool echoRequestReachesServer(Pair &pair, const int timeoutMs) {
        std::vector<uint8_t> unused;
        return echoRequestReachesServer(pair, timeoutMs, unused);
    }

    /**
     * 行为用例环境
     *
     * 解析器的系统解析与公网 DNS 直查都返回 127.0.0.1（127.0.0.1 属于私网地址，
     * 默认的"优先广域网"会追加一次直查），端点只会指向回环地址。
     * 解析器以指针注入设备：必须先于设备构造、晚于设备销毁（成员声明顺序保证）。
     */
    class PeerDomainBehaviorTest : public testing::Test {
    protected:
        FakeResolver fake{"127.0.0.1"};
        Hairpin hairpin;
        Pair pair;

        void TearDown() override {
            hairpin.close();
            pair.stop();
        }
    };

    TEST_F(PeerDomainBehaviorTest, DomainPeerRoamsToNatLoopbackAddressAtHome) {
        // 在家：握手发往公网地址 h1，应答来自路由器内网地址 h3 → 漫游到 h3（WireGuard 标准行为）。
        // 内网地址可达时数据照常可用——真机实测有的路由器对"发往它公网地址"的握手会应答，
        // 之后的保活/数据包却不回，不漫游的话在家反而不通
        ASSERT_TRUE(hairpin.open());
        hairpin.replySourceForwards = true;
        pair.genKeys();
        pair.init(Pair::clientPeer(pair.pkS, hairpin.publicPort, "peer.test"), Pair::passivePeer(pair.pkC));
        pair.client.device->setDomainResolver(fake.make());
        pair.run();
        hairpin.run(pair.serverPort());

        ASSERT_TRUE(waitUntil([&] { return pair.client.respRecv.load() > 0; }, 10000));
        EXPECT_EQ(fake.systemCalls.load(), 0); // 握手成功：没有理由重解析

        // 漫游到 h3 后，数据直接发往 h3，不再经过 h1
        const int toForwarderBefore = hairpin.clientToForwarder.load();
        std::vector<uint8_t> request;
        ASSERT_TRUE(echoRequestReachesServer(pair, 3000, request));
        mesh::writePacket(pair.server.testFd, mesh::kernelIcmpReply(request));
        std::vector<uint8_t> reply;
        ASSERT_TRUE(mesh::recvPacket(pair.client.testFd, reply, 3000));
        EXPECT_EQ(reply[mesh::kIcmpOffset], 0);
        EXPECT_GE(hairpin.clientToReplySource.load(), 1);
        EXPECT_EQ(hairpin.clientToForwarder.load(), toForwarderBefore);
    }

    TEST_F(PeerDomainBehaviorTest, IpPeerRoamsToAnswerSource) {
        // 采用应答来源（漫游）；域名端点与固定 IP 端点行为一致
        ASSERT_TRUE(hairpin.open());
        pair.genKeys();
        pair.init(Pair::clientPeer(pair.pkS, hairpin.publicPort, nullptr), Pair::passivePeer(pair.pkC));
        pair.run();
        hairpin.run(pair.serverPort());

        ASSERT_TRUE(waitUntil([&] { return pair.client.respRecv.load() > 0; }, 10000));
        // 漫游到 h3 后，后续数据包发到 h3：h3 不转发，到不了服务端
        EXPECT_FALSE(echoRequestReachesServer(pair, 1500));
        EXPECT_GE(hairpin.clientToReplySource.load(), 1);
    }

    TEST_F(PeerDomainBehaviorTest, HostNudgeRestoresRoamedEndpointAfterLeavingHome) {
        // 2026-11-27 真机：在家漫游到路由器内网地址，离开家后这个地址不可达，握手永远
        // 发不到对端。宿主在网络切换时提醒 → 重解析把端点恢复为解析结果 → 恢复
        ASSERT_TRUE(hairpin.open());
        hairpin.replySourceForwards = true;
        pair.genKeys();
        pair.init(Pair::clientPeer(pair.pkS, hairpin.publicPort, "peer.test"), Pair::passivePeer(pair.pkC));
        pair.client.device->setDomainResolver(fake.make());
        pair.run();
        hairpin.run(pair.serverPort());

        // 在家：漫游到 h3，数据可用
        ASSERT_TRUE(waitUntil([&] { return pair.client.respRecv.load() > 0; }, 10000));
        ASSERT_TRUE(echoRequestReachesServer(pair, 3000));

        // 离家：路由器不再做 NAT 回流（应答直接从 h1 回来），内网地址 h3 不可达
        hairpin.hairpin = false;
        hairpin.replySourceForwards = false;
        EXPECT_FALSE(echoRequestReachesServer(pair, 1500)); // 端点仍是 h3：有去无回

        // 宿主提醒（网络切换）：重解析发现解析结果与漫游后的端点不同，恢复端点并强制握手
        const int responsesBefore = pair.client.respRecv.load();
        ASSERT_TRUE(pair.client.device->resolvePeerEndpoint(pair.pkS));
        ASSERT_TRUE(waitUntil([&] { return fake.systemCalls.load() >= 1; }, 8000));
        ASSERT_TRUE(waitUntil([&] { return pair.client.respRecv.load() > responsesBefore; }, 8000));
        // 端点恢复为解析结果 h1：数据经 h1 转发到服务端，也不再往不可达的 h3 发
        const int toReplyBefore = hairpin.clientToReplySource.load();
        ASSERT_TRUE(echoRequestReachesServer(pair, 5000));
        EXPECT_EQ(hairpin.clientToReplySource.load(), toReplyBefore);
    }

    TEST_F(PeerDomainBehaviorTest, IpPeerAdoptsPeerInitiatedHandshakeSource) {
        ASSERT_TRUE(hairpin.open());
        hairpin.forward = false;
        pair.genKeys();
        pair.init(Pair::clientPeer(pair.pkS, hairpin.publicPort, nullptr), Pair::passivePeer(pair.pkC));
        const Endpoint clientEndpoint{ip("127.0.0.1"), static_cast<uint16_t>(pair.client.device->localPort())};
        pair.run();
        hairpin.run(pair.serverPort());
        // 同上：先等客户端发出自己的握手请求，再让服务端发起，避免撞车
        ASSERT_TRUE(waitUntil([&] { return hairpin.clientToForwarder.load() > 0; }, 5000));
        ASSERT_TRUE(pair.server.device->updatePeerEndpoint(pair.pkC, clientEndpoint));

        ASSERT_TRUE(waitUntil([&] { return pair.client.respSend.load() > 0; }, 5000));
        // 采用了握手请求的来源：出站数据直接发给服务端，不再发往 h1
        const int toForwarderBefore = hairpin.clientToForwarder.load();
        EXPECT_TRUE(echoRequestReachesServer(pair, 3000));
        EXPECT_EQ(hairpin.clientToForwarder.load(), toForwarderBefore);
    }

    // ================= 行为：核心自愈 =================

    /**
     * 端点失效的场景（如漫游到离开家后的内网地址：地址不可达，端口不变）
     *
     * 配置的端点与域名解析结果一致：IPv6 回环 ::1 + 服务端端口（服务端只绑 ::1）。
     * 运行时端点却已漫游到 IPv4 回环 127.0.0.1 上的同一端口——那个地址没有人监听，
     * 握手发不到对端（端口与服务端一致，只有地址失效；全程不离开本机）
     */
    void makeStaleEndpoint(Pair &pair, FakeResolver &fake) {
        pair.genKeys();
        pair.initServer(Pair::passivePeer(pair.pkC), std::make_shared<IPAddress>(ipV6()));
        PeerConfig peer = Pair::clientPeer(pair.pkS, pair.serverPort(), "peer.test");
        peer.endpoint.address = ipV6();
        peer.dnsPrefer = DnsPrefer::FORCE_IPV6;
        pair.initClient(peer);
        pair.client.device->setDomainResolver(fake.make()); // IPv6 解析结果即 ::1
        ASSERT_TRUE(pair.client.device->updatePeerEndpoint(pair.pkS, Endpoint{ip("127.0.0.1"), pair.serverPort()}));
    }

    TEST_F(PeerDomainBehaviorTest, StaleHandshakesTriggerDomainResolve) {
        // 漫游到的地址不可达、握手连续失联：核心自己重解析域名，把端点恢复为解析结果，
        // 不需要宿主介入
        makeStaleEndpoint(pair, fake);
        pair.run();

        // 握手限频 5s：三次失配约 10s，再加一个心跳周期
        ASSERT_TRUE(waitUntil([&] { return pair.client.respRecv.load() > 0; }, 30000));
        EXPECT_GE(fake.systemCalls.load(), 1);
        // 恢复后端到端可用
        EXPECT_TRUE(echoRequestReachesServer(pair, 3000));
    }

    TEST_F(PeerDomainBehaviorTest, HostNudgeResolvesAndForcesHandshake) {
        // 不必等三次失配：提醒后立即重解析并强制握手
        makeStaleEndpoint(pair, fake);
        pair.run();
        // 等心跳线程发出的第一个握手请求落地：在途的握手请求会拦截并发的强制握手
        ASSERT_TRUE(waitUntil([&] { return pair.client.initSent.load() > 0; }, 5000));

        ASSERT_TRUE(pair.client.device->resolvePeerEndpoint(pair.pkS));
        ASSERT_TRUE(waitUntil([&] { return pair.client.respRecv.load() > 0; }, 8000));
        EXPECT_GE(fake.systemCalls.load(), 1);
    }

    /** 服务端先行、客户端随后构建：域名端点的配置里带上服务端端口（宿主下发的起始端点） */
    void initDomainClientAtServerPort(Pair &pair, FakeResolver &fake) {
        pair.genKeys();
        pair.initServer(Pair::passivePeer(pair.pkC));
        pair.initClient(Pair::clientPeer(pair.pkS, pair.serverPort(), "peer.test"));
        pair.client.device->setDomainResolver(fake.make());
    }

    TEST_F(PeerDomainBehaviorTest, HostNudgeWithSameAddressStillHandshakes) {
        // 解析结果与当前端点一致也要握手：让对端学到新网络的源地址
        initDomainClientAtServerPort(pair, fake);
        pair.run();
        ASSERT_TRUE(waitUntil([&] { return pair.client.respRecv.load() > 0; }, 10000));

        const int initiationsBefore = pair.client.initSent.load();
        const int responsesBefore = pair.client.respRecv.load();
        ASSERT_TRUE(pair.client.device->resolvePeerEndpoint(pair.pkS));
        ASSERT_TRUE(waitUntil([&] { return pair.client.initSent.load() > initiationsBefore; }, 8000));
        ASSERT_TRUE(waitUntil([&] { return pair.client.respRecv.load() > responsesBefore; }, 5000));
        EXPECT_EQ(fake.systemCalls.load(), 1);
    }

    TEST_F(PeerDomainBehaviorTest, HostNudgeStillHandshakesWhenResolveFails) {
        // 网络切换的瞬间 DNS 可能还不通：解析失败时端点保持不变，提醒照样对当前端点握手
        initDomainClientAtServerPort(pair, fake);
        pair.run();
        ASSERT_TRUE(waitUntil([&] { return pair.client.respRecv.load() > 0; }, 10000));

        // 各路解析全部失败（默认偏好 IPv4，失败后回退 IPv6：两路都抛异常）
        fake.ipv4Throws = true;
        fake.ipv6Throws = true;
        const int initiationsBefore = pair.client.initSent.load();
        const int responsesBefore = pair.client.respRecv.load();
        ASSERT_TRUE(pair.client.device->resolvePeerEndpoint(pair.pkS));
        ASSERT_TRUE(waitUntil([&] { return pair.client.initSent.load() > initiationsBefore; }, 8000));
        ASSERT_TRUE(waitUntil([&] { return pair.client.respRecv.load() > responsesBefore; }, 5000));
        EXPECT_EQ(fake.systemCalls.load(), 2); // IPv4、IPv6 各试一次
    }

    TEST_F(PeerDomainBehaviorTest, NudgeIsRejectedForIpPeerAndUnknownPeer) {
        pair.genKeys();
        pair.init(Pair::clientPeer(pair.pkS, 0, nullptr), Pair::passivePeer(pair.pkC));
        EXPECT_FALSE(pair.client.device->resolvePeerEndpoint(pair.pkS)); // 固定 IP 端点：无域名可解析
        PublicKey unknown{};
        EXPECT_FALSE(pair.client.device->resolvePeerEndpoint(unknown));
    }

    TEST_F(PeerDomainBehaviorTest, ConfiguredDnsServersAreQueriedBeforeSystemResolver) {
        // PeerConfig::dnsServers 随端点交给核心：重解析时先向配置的 DNS 直查
        pair.genKeys();
        pair.initServer(Pair::passivePeer(pair.pkC));
        PeerConfig peer = Pair::clientPeer(pair.pkS, pair.serverPort(), "peer.test");
        peer.dnsServers = {"198.51.100.1"};
        pair.initClient(peer);
        pair.client.device->setDomainResolver(fake.make());
        pair.run();
        ASSERT_TRUE(waitUntil([&] { return pair.client.respRecv.load() > 0; }, 10000));

        ASSERT_TRUE(pair.client.device->resolvePeerEndpoint(pair.pkS));
        // 配置的 DNS 与系统解析器同时发出查询；系统解析在后台线程里跑，等它跑完再结束用例
        ASSERT_TRUE(waitUntil([&] { return fake.directCalls.load() >= 1 && fake.systemCalls.load() >= 1; }, 8000));
        // 答案仍是回环地址：隧道照常可用
        ASSERT_TRUE(echoRequestReachesServer(pair, 3000));
    }
} // namespace
