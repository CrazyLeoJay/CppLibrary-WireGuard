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
                const std::string text = address.toIpStr();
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
            // 依次向引导用的递归 DNS 查询，直到有人应答
            const auto lookup = [&](const std::string &name, const uint16_t qtype, DNS::DnsMessage &out) {
                for (const auto &server: bootstrapServers) {
                    const int remaining = remainingMs(deadline);
                    if (remaining <= 0) {
                        return false;
                    }
                    try {
                        out = DNS::queryDnsServer(server, name, qtype, true, std::min(remaining, kStepTimeoutMs));
                        return true;
                    } catch (const std::exception &e) {
                        LOG_INFO("向 %{public}s 查 %{public}s 的 %{public}s 记录失败：%{public}s", server.c_str(),
                                 name.c_str(), qtype == kTypeNS ? "NS" : recordName(qtype), e.what());
                    }
                }
                return false;
            };

            DNS::DnsMessage nsAnswer{};
            if (!lookup(zoneName, kTypeNS, nsAnswer) || nsAnswer.rcode != 0) {
                return zone; // 没人应答，或这个名字不存在：交给上一级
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
            if (zone.servers.empty() && unresolved.empty()) {
                return zone; // 没有自己的 NS 记录：交给上一级
            }
            for (const auto &name: unresolved) {
                for (const uint16_t qtype: {kTypeA, kTypeAAAA}) {
                    DNS::DnsMessage addresses{};
                    if (!lookup(name, qtype, addresses)) {
                        break;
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
                                            const std::vector<std::string> &bootstrapServers) {
            const auto deadline = Clock::now() + std::chrono::milliseconds(AUTHORITATIVE_QUERY_BUDGET_MS);
            return resolveWithin(domain, addressFamily, bootstrapServers, deadline, 0);
        }

        IPAddress AuthoritativeDns::resolveWithin(const std::string &domain, const IPAddress::Family addressFamily,
                                                  const std::vector<std::string> &bootstrapServers,
                                                  const TimePoint &deadline, const int depth) {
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
                    answer = DNS::queryDnsServer(serverText(server), domain, qtype, false,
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
                        return record.address;
                    }
                }
                for (const auto &record: answer.answers) {
                    if (record.type == kTypeCNAME && !record.target.empty()) {
                        if (depth >= kMaxCnameDepth) {
                            throw WGException("权威直查 %s 失败：CNAME 跳数超过 %d", domain.c_str(), kMaxCnameDepth);
                        }
                        // 目标在别的 zone，应答里没带它的地址：对目标名重新走一遍
                        return resolveWithin(record.target, addressFamily, bootstrapServers, deadline, depth + 1);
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
