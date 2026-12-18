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

#include "tools/dns_authority.h"

#include <algorithm>
#include <cctype>

#include "WGException.h"
#include "logs.h"

namespace WireGuard {
    namespace Tools {
        namespace {
            /** 向一台服务器发一次查询的等待上限；总预算由调用方按剩余时间收紧 */
            constexpr int kStepTimeoutMs = 2000;

            /**
             * 向引导 DNS 查 NS 记录时每台最多等多久
             * 引导查询正常几十毫秒就有结果；列表里可能有不通的服务器，等久了会把找权威服务器的时间预算吃光
             */
            constexpr int kBootstrapTimeoutMs = 1000;

            /** 权威服务器列表的缓存上限：权威服务器很少变动 */
            constexpr auto kMaxZoneCache = std::chrono::hours(1);

            /** CNAME 目标名重新解析的跳数上限 */
            constexpr int kMaxCnameDepth = 3;

            constexpr uint16_t kTypeA = static_cast<uint16_t>(DNS::RecordType::A);
            constexpr uint16_t kTypeNS = static_cast<uint16_t>(DNS::RecordType::NS);
            constexpr uint16_t kTypeCNAME = static_cast<uint16_t>(DNS::RecordType::CNAME);
            constexpr uint16_t kTypeAAAA = static_cast<uint16_t>(DNS::RecordType::AAAA);

            /** 小写、去掉结尾点 */
            std::string normalizeName(const std::string &name) {
                std::string normalized;
                for (const char c: name) {
                    normalized += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                }
                while (!normalized.empty() && normalized.back() == '.') {
                    normalized.pop_back();
                }
                return normalized;
            }

            /** 去掉 toIpStr() 给 IPv6 加的方括号：服务器地址要能直接交给 getaddrinfo */
            std::string serverText(const IPAddress &address) {
                std::string text = address.toIpStr();
                if (text.size() > 2 && text.front() == '[' && text.back() == ']') {
                    return text.substr(1, text.size() - 2);
                }
                return text;
            }

            const char *recordName(const uint16_t qtype) {
                return qtype == kTypeA ? "A" : "AAAA";
            }

            /** 距 deadline 还有多少毫秒；已经过了返回 0 */
            int remainingMs(const TimePoint &deadline) {
                const long remaining =
                    std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
                return static_cast<int>(std::max(remaining, 0L));
            }

            std::string join(const std::vector<IPAddress> &servers) {
                std::string text;
                for (const auto &server: servers) {
                    if (!text.empty()) {
                        text += ", ";
                    }
                    text += serverText(server);
                }
                return text;
            }
        } // namespace

        std::vector<std::string> authoritativeZoneCandidates(const std::string &domain) {
            const std::string name = normalizeName(domain);
            std::vector<std::string> candidates;
            if (name.empty() || name.find('.') == std::string::npos) {
                return candidates;
            }
            candidates.push_back(name);
            for (size_t dot = name.find('.'); dot != std::string::npos; dot = name.find('.', dot + 1)) {
                const std::string parent = name.substr(dot + 1);
                if (parent.find('.') == std::string::npos) {
                    break; // 只剩顶级域（com）：域名的权威服务器不会在它那一层
                }
                candidates.push_back(parent);
            }
            return candidates;
        }

        AuthoritativeDns &sharedAuthoritativeDns() {
            static AuthoritativeDns instance;
            return instance;
        }

        AuthoritativeDns::Zone AuthoritativeDns::discover(const std::string &zoneName,
                                                          const std::vector<std::string> &bootstrapServers,
                                                          const TimePoint &deadline) {
            Zone zone;
            // 超时过的引导 DNS：这次发现里不再问它（多半是不通，再问只是白等）
            std::vector<bool> reachable(bootstrapServers.size(), true);

            /**
             * 向引导 DNS 依次查询，直到有人给出满足条件的应答
             *
             * 调用方把公共递归 DNS 排在前面、用户填的「解析DNS」排在最后；只认支持递归的服务器（RA=1）
             * 给出的答案，并且不能只信头一台。用户填的可能是台权威服务器，它不做递归，问它不归自己管的
             * 域名，回答五花八门且都不可信：有"域名不存在"，也有格式合法却指错的 NS 记录（实测阿里云的
             * dns31.hichina.com 对 synology.me、baidu.com 都回 ns1/ns2.alidns.com，而那边并没有这些 zone）。
             * 只看"应答里有没有 NS 记录"挡不住后面这种，所以要看 RA：真正的递归解析器回答时 RA=1。
             */
            const auto askUntilUsable = [&](const std::string &name, const uint16_t qtype,
                                            const std::function<bool(const DNS::DnsMessage &)> &usable,
                                            DNS::DnsMessage &out) {
                for (size_t i = 0; i < bootstrapServers.size(); ++i) {
                    if (!reachable[i]) {
                        continue;
                    }
                    const int remaining = remainingMs(deadline);
                    if (remaining <= 0) {
                        return false;
                    }
                    const auto &server = bootstrapServers[i];
                    const char *typeName = qtype == kTypeNS ? "NS" : recordName(qtype);
                    try {
                        out = DNS::queryDnsServer(name, qtype, server, true,
                                                 std::min(remaining, kBootstrapTimeoutMs));
                    } catch (const std::exception &e) {
                        reachable[i] = false;
                        LOG_INFO("向 %{public}s 查 %{public}s 的 %{public}s 记录失败：%{public}s", server.c_str(),
                                 name.c_str(), typeName, e.what());
                        continue;
                    }
                    if (usable(out)) {
                        return true;
                    }
                    LOG_INFO(
                        "向 %{public}s 查 %{public}s 的 %{public}s 记录：对方给不出可用的答案（RA=%{public}d RCODE=%{public}u），换一台问",
                        server.c_str(), name.c_str(), typeName, out.recursionAvailable ? 1 : 0,
                        static_cast<unsigned>(out.rcode));
                }
                return false;
            };
            // 只有支持递归的服务器（RA=1）给出的 NS 记录/地址才算数：权威服务器的回答不可信（见上）
            const auto hasNameservers = [](const DNS::DnsMessage &message) {
                if (!message.recursionAvailable) {
                    return false;
                }
                for (const auto &record: message.answers) {
                    if (record.type == kTypeNS && !record.target.empty()) {
                        return true;
                    }
                }
                return false;
            };
            const auto hasAddresses = [](const DNS::DnsMessage &message) {
                if (!message.recursionAvailable) {
                    return false;
                }
                for (const auto &record: message.answers) {
                    if (record.hasAddress) {
                        return true;
                    }
                }
                return false;
            };

            DNS::DnsMessage nsAnswer{};
            if (!askUntilUsable(zoneName, kTypeNS, hasNameservers, nsAnswer)) {
                return zone; // 谁都说不出这个 zone 的 NS：交给上一级
            }
            std::vector<std::string> unresolved; // 应答里没带地址的 NS 名字
            uint32_t ttl = 0;
            for (const auto &record: nsAnswer.answers) {
                if (record.type != kTypeNS || record.target.empty()) {
                    continue;
                }
                ttl = ttl == 0 ? record.ttl : std::min(ttl, record.ttl);
                bool addressed = false;
                // 附加段里的 glue：NS 名字在本 zone 内时随应答一起带地址
                for (const auto &glue: nsAnswer.additional) {
                    if (glue.hasAddress && glue.name == record.target) {
                        zone.servers.push_back(glue.address);
                        addressed = true;
                    }
                }
                if (!addressed) {
                    unresolved.push_back(record.target);
                }
            }
            for (const auto &name: unresolved) {
                for (const uint16_t qtype: {kTypeA, kTypeAAAA}) {
                    DNS::DnsMessage addresses{};
                    if (!askUntilUsable(name, qtype, hasAddresses, addresses)) {
                        continue; // 这一族谁都没给出地址：换另一族
                    }
                    for (const auto &record: addresses.answers) {
                        if (record.type == qtype && record.hasAddress) {
                            zone.servers.push_back(record.address);
                        }
                    }
                }
            }
            if (zone.servers.empty()) {
                return zone;
            }
            // IPv4 优先（没有 IPv6 的网络也问得到），同一族内保持应答顺序
            std::stable_sort(zone.servers.begin(), zone.servers.end(), [](const IPAddress &a, const IPAddress &b) {
                return a.family == IPAddress::IPv4 && b.family != IPAddress::IPv4;
            });
            // 多个 NS 名字可能落在同一批地址上：去掉重复的
            zone.servers.erase(
                std::unique(zone.servers.begin(), zone.servers.end(),
                            [](const IPAddress &a, const IPAddress &b) { return a == b; }),
                zone.servers.end());
            const auto cacheSeconds =
                std::min<std::chrono::seconds>(std::chrono::seconds(std::max(ttl, 60U)), kMaxZoneCache);
            zone.expiresAt = Clock::now() + cacheSeconds;
            LOG_INFO("域名 %{public}s 的权威服务器：%{public}s（缓存 %{public}lld 秒）", zoneName.c_str(),
                     join(zone.servers).c_str(), static_cast<long long>(cacheSeconds.count()));
            return zone;
        }

        AuthoritativeDns::Zone AuthoritativeDns::zoneFor(const std::string &domain,
                                                         const std::vector<std::string> &bootstrapServers,
                                                         const TimePoint &deadline) {
            const auto candidates = authoritativeZoneCandidates(domain);
            {
                std::lock_guard<std::mutex> lock(mutex_);
                for (const auto &candidate: candidates) {
                    const auto it = zones_.find(candidate);
                    if (it != zones_.end() && Clock::now() < it->second.expiresAt) {
                        return it->second;
                    }
                }
            }
            for (const auto &candidate: candidates) {
                if (remainingMs(deadline) <= 0) {
                    throw WGException("查找 %s 的权威服务器超过时间预算", domain.c_str());
                }
                const Zone zone = discover(candidate, bootstrapServers, deadline);
                if (!zone.servers.empty()) {
                    std::lock_guard<std::mutex> lock(mutex_);
                    zones_[candidate] = zone;
                    return zone;
                }
            }
            throw WGException("没有找到 %s 的权威服务器", domain.c_str());
        }

        IPAddress AuthoritativeDns::resolve(const std::string &domain, const IPAddress::Family addressFamily,
                                            const std::vector<std::string> &bootstrapServers,
                                            std::string *answeredBy) {
            const auto deadline = Clock::now() + std::chrono::milliseconds(AUTHORITATIVE_QUERY_BUDGET_MS);
            return resolveWithin(domain, addressFamily, bootstrapServers, deadline, 0, answeredBy);
        }

        IPAddress AuthoritativeDns::resolveWithin(const std::string &domain, const IPAddress::Family addressFamily,
                                                  const std::vector<std::string> &bootstrapServers,
                                                  const TimePoint &deadline, const int depth,
                                                  std::string *answeredBy) {
            const uint16_t qtype = addressFamily == IPAddress::IPv4 ? kTypeA : kTypeAAAA;
            const Zone zone = zoneFor(domain, bootstrapServers, deadline);
            std::string lastError = "没有可用的权威服务器";
            for (const auto &server: zone.servers) {
                const int remaining = remainingMs(deadline);
                if (remaining <= 0) {
                    lastError = "超过时间预算";
                    break;
                }
                DNS::DnsMessage answer{};
                try {
                    answer = DNS::queryDnsServer(domain, qtype, serverText(server), false,
                                                 std::min(remaining, kStepTimeoutMs));
                } catch (const std::exception &e) {
                    lastError = e.what();
                    LOG_INFO("向权威服务器 %{public}s 查 %{public}s 的 %{public}s 记录失败：%{public}s",
                             serverText(server).c_str(), domain.c_str(), recordName(qtype), e.what());
                    continue; // 这台不应答：换下一台
                }
                // 对这个域名只有委派（不是它管的 zone）：应答不带 AA 标志
                if (!answer.authoritativeAnswer) {
                    lastError = serverText(server) + " 给出的不是权威应答";
                    continue;
                }
                // 以下都是权威服务器的确定结论，换谁来问都一样：直接报出来，不动缓存
                if (answer.rcode != 0) {
                    throw WGException("权威直查 %s 失败：权威服务器确认域名不存在（RCODE=%u）", domain.c_str(),
                                      static_cast<unsigned>(answer.rcode));
                }
                for (const auto &record: answer.answers) {
                    if (record.type == qtype && record.hasAddress) {
                        if (answeredBy != nullptr) {
                            *answeredBy = serverText(server);
                        }
                        return record.address;
                    }
                }
                for (const auto &record: answer.answers) {
                    if (record.type == kTypeCNAME && !record.target.empty()) {
                        if (depth >= kMaxCnameDepth) {
                            throw WGException("权威直查 %s 失败：CNAME 跳数超过 %d", domain.c_str(), kMaxCnameDepth);
                        }
                        // 目标在别的 zone，应答里没带它的地址：对目标名重新走一遍
                        return resolveWithin(record.target, addressFamily, bootstrapServers, deadline, depth + 1,
                                             answeredBy);
                    }
                }
                throw WGException("权威直查 %s 失败：权威服务器没有该域名的 %s 记录", domain.c_str(),
                                  recordName(qtype));
            }
            // 这批权威服务器都问不出结果：丢掉缓存，下次重新发现
            invalidate(domain);
            throw WGException("权威直查 %s 失败：%s", domain.c_str(), lastError.c_str());
        }

        void AuthoritativeDns::invalidate(const std::string &domain) {
            std::lock_guard<std::mutex> lock(mutex_);
            for (const auto &candidate: authoritativeZoneCandidates(domain)) {
                zones_.erase(candidate);
            }
        }
    } // namespace Tools
} // namespace WireGuard
