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

#include "tools/peer_domain.h"

#include <chrono>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <vector>

#include "tools/dns_authority.h"
#include "tools/wg_dns.h"

namespace WireGuard {
    namespace Tools {
        namespace {
            /** 等直查来源（配置的 DNS、权威服务器）出结果的最长时间；用完即视为该来源失败 */
            constexpr auto kDirectSourceBudget = std::chrono::milliseconds(5000);

            /** 直查已有结果后，最多再等系统解析这么久，只为把它的答案一并记进报告 */
            constexpr auto kSystemGracePeriod = std::chrono::milliseconds(50);

            DNS::IPType toIpType(const IPAddress::Family family) {
                return family == IPAddress::IPv4 ? DNS::IPV4 : DNS::IPV6;
            }

            /**
             * 一个来源给出的一条应答：地址，以及是哪台服务器给的
             * 系统解析器说不出自己用的是哪台 DNS，server 留空
             */
            struct Lookup {
                IPAddress address;
                std::string server;
            };

            // 三个来源的可调用对象都按值持有依赖：查询任务可能在后台线程里跑到调用方返回之后

            /** 系统解析器 */
            struct SystemLookup {
                std::function<IPAddress(const std::string &domain, IPAddress::Family family)> query;

                Lookup operator()(const std::string &domain, const IPAddress::Family family) const {
                    return Lookup{query(domain, family), ""};
                }
            };

            /** 向一台指定的 DNS 服务器直查 */
            struct DirectLookup {
                std::function<IPAddress(const std::string &domain, IPAddress::Family family,
                                        const std::string &dnsServer)>
                    query;
                std::string server;

                Lookup operator()(const std::string &domain, const IPAddress::Family family) const {
                    return Lookup{query(domain, family, server), server};
                }
            };

            /** 向域名的权威服务器直查 */
            struct AuthoritativeLookup {
                std::function<AuthoritativeAnswer(const std::string &domain, IPAddress::Family family,
                                                  const std::vector<std::string> &bootstrapServers)>
                    query;
                std::vector<std::string> bootstrapServers;

                Lookup operator()(const std::string &domain, const IPAddress::Family family) const {
                    const AuthoritativeAnswer answer = query(domain, family, bootstrapServers);
                    return Lookup{answer.address, answer.server};
                }
            };

            /** 按地址族偏好向一个来源查询：偏好决定尝试顺序，强制模式不回退 */
            template <typename Source>
            Lookup resolveWithPrefer(const Source &source, const std::string &domain, const DnsPrefer prefer) {
                switch (prefer) {
                    case DnsPrefer::FORCE_IPV6:
                        return source(domain, IPAddress::IPv6);
                    case DnsPrefer::FORCE_IPV4:
                        return source(domain, IPAddress::IPv4);
                    case DnsPrefer::PREFER_IPV6:
                        try {
                            return source(domain, IPAddress::IPv6);
                        } catch (const std::exception &) {
                            return source(domain, IPAddress::IPv4);
                        }
                    case DnsPrefer::PREFER_IPV4:
                    default:
                        try {
                            return source(domain, IPAddress::IPv4);
                        } catch (const std::exception &) {
                            return source(domain, IPAddress::IPv6);
                        }
                }
            }

            /** 一个来源的查询结果：工作线程写入，等待方可以限时等 */
            class SourceResult {
            public:
                void succeed(const Lookup &lookup) {
                    std::lock_guard<std::mutex> lock(mutex_);
                    lookup_ = lookup;
                    ok_ = true;
                    finish();
                }

                void fail(const std::string &error) {
                    std::lock_guard<std::mutex> lock(mutex_);
                    error_ = error;
                    finish();
                }

                /** @return true=在 timeout 内跑完（成败见 isOk） */
                bool waitFor(const std::chrono::milliseconds timeout) {
                    std::unique_lock<std::mutex> lock(mutex_);
                    return condition_.wait_for(lock, timeout, [this] { return done_; });
                }

                bool isDone() const {
                    std::lock_guard<std::mutex> lock(mutex_);
                    return done_;
                }

                bool isOk() const {
                    std::lock_guard<std::mutex> lock(mutex_);
                    return ok_;
                }

                Lookup lookup() const {
                    std::lock_guard<std::mutex> lock(mutex_);
                    return lookup_;
                }

                std::string error() const {
                    std::lock_guard<std::mutex> lock(mutex_);
                    return error_;
                }

            private:
                /** 持锁调用 */
                void finish() {
                    done_ = true;
                    condition_.notify_all();
                }

                mutable std::mutex mutex_;
                std::condition_variable condition_;
                bool done_ = false;
                bool ok_ = false;
                Lookup lookup_{};
                std::string error_;
            };

            /**
             * 在独立线程里执行查询，异常转成失败结果
             * 线程不 join：没被等到结果的任务自己跑完即结束，所以查询必须自带依赖的副本
             */
            std::shared_ptr<SourceResult> runAsync(const std::function<Lookup()> &query) {
                const auto result = std::make_shared<SourceResult>();
                const auto run = [result, query] {
                    try {
                        result->succeed(query());
                    } catch (const std::exception &e) {
                        result->fail(e.what());
                    } catch (...) {
                        result->fail("未知异常");
                    }
                };
                try {
                    std::thread(run).detach();
                } catch (const std::exception &) {
                    run(); // 起不了线程（资源耗尽）：就地执行，不因此让解析失败
                }
                return result;
            }

            /** 权威来源在报告里的名字：知道是哪台服务器应答就带上 */
            std::string authoritativeSourceName(const SourceResult &result) {
                const std::string server = result.lookup().server;
                return server.empty() ? "权威" : "权威(" + server + ")";
            }

            /**
             * 生产环境的权威查询：向域名的权威服务器直查，并带回是哪一台应答的
             * 完整解析流程与「解析测试」的权威查询共用它，两处行为一致
             */
            std::function<AuthoritativeAnswer(const std::string &domain, IPAddress::Family family,
                                              const std::vector<std::string> &bootstrapServers)>
            authoritativeQuery() {
                return [](const std::string &domain, const IPAddress::Family family,
                          const std::vector<std::string> &bootstrapServers) {
                    AuthoritativeAnswer answer{};
                    answer.address =
                        sharedAuthoritativeDns().resolve(domain, family, bootstrapServers, &answer.server);
                    return answer;
                };
            }
        } // namespace

        DomainResolver makeSystemDomainResolver() {
            DomainResolver resolver;
            resolver.system = [](const std::string &domain, const IPAddress::Family family) {
                return DNS::readDomainToIp(domain, toIpType(family));
            };
            resolver.direct = [](const std::string &domain, const IPAddress::Family family,
                                 const std::string &dnsServer) {
                return DNS::readDomainToIpFromDnsServer(domain, toIpType(family), dnsServer);
            };
            resolver.publicServers = {"223.5.5.5", "119.29.29.29"};
            // 权威服务器列表按 zone 缓存，各 Peer 共用
            resolver.authoritative = authoritativeQuery();
            return resolver;
        }

        IPAddress resolvePeerDomain(const std::string &domain, const DnsPrefer prefer, const DnsScope scope,
                                    const DomainResolver &resolver) {
            DomainResolveReport report;
            return resolvePeerDomain(domain, prefer, scope, resolver, report);
        }

        IPAddress resolvePeerDomain(const std::string &domain, const DnsPrefer prefer, const DnsScope scope,
                                    const DomainResolver &resolver, DomainResolveReport &report) {
            report = DomainResolveReport{};

            // 发现权威服务器时的引导 DNS：公共递归 DNS 排最前，用户填的放最后。
            // 公共递归 DNS 按上级委派查找，答案可靠；用户填的可能是台权威服务器，手里也许还留着
            // 别的域名的旧 zone（实测阿里云的 dns31.hichina.com 对 synology.me 就是），不能先问它。
            // 公共的都答不上来（如内网专用域名、公共 DNS 不通的网络）时再问用户填的
            std::vector<std::string> bootstrapServers = resolver.publicServers;
            bootstrapServers.insert(bootstrapServers.end(), resolver.dnsServers.begin(), resolver.dnsServers.end());

            // 直查来源按优先级排列：配置的 DNS 在前（按填写顺序），权威服务器在后
            std::vector<std::string> names;
            std::vector<std::shared_ptr<SourceResult> > results;
            for (const auto &server: resolver.dnsServers) {
                const DirectLookup lookup{resolver.direct, server};
                results.push_back(runAsync([lookup, domain, prefer] { return resolveWithPrefer(lookup, domain, prefer); }));
                names.push_back("配置DNS(" + server + ")");
            }
            const size_t authoritativeIndex = results.size();
            if (resolver.authoritative) {
                const AuthoritativeLookup lookup{resolver.authoritative, bootstrapServers};
                results.push_back(runAsync([lookup, domain, prefer] { return resolveWithPrefer(lookup, domain, prefer); }));
                names.push_back("权威"); // 应答的服务器出结果后才知道，取名字时再补上
            }

            /** 某个直查来源在报告里的名字 */
            const auto sourceName = [&names, authoritativeIndex](const size_t i, const SourceResult &result) {
                return i == authoritativeIndex ? authoritativeSourceName(result) : names[i];
            };

            // 系统解析器与直查来源同时开跑：直查都失败时它已经在查了，不必从头等。
            // 没有直查来源时就在当前线程里查
            std::shared_ptr<SourceResult> system;
            if (!results.empty()) {
                const SystemLookup lookup{resolver.system};
                system = runAsync([lookup, domain, prefer] { return resolveWithPrefer(lookup, domain, prefer); });
            }

            /** 把已经出结果的直查来源记进报告：失败的记入 failures，与采用地址不同的记入 others */
            const auto recordDirectAnswers = [&names, &results, &report, &sourceName](const IPAddress &chosen,
                                                                                       const bool chosenYet) {
                for (size_t i = 0; i < results.size(); ++i) {
                    if (!results[i]->isDone()) {
                        continue;
                    }
                    if (!results[i]->isOk()) {
                        report.failures.push_back(sourceName(i, *results[i]) + "：" + results[i]->error());
                    } else if (chosenYet && !(results[i]->lookup().address == chosen)) {
                        report.others.push_back(sourceName(i, *results[i]) + "=" +
                                                results[i]->lookup().address.toIpStr());
                    }
                }
            };

            // "优先本地"：系统（本地）解析的结果排最前，与直查来源加入之前的行为一致——
            // 在家时路由器 DNS 对自家域名返回内网地址，选这个范围的用户要的就是它。
            // 系统解析失败时再按顺序退到直查来源
            if (scope == DnsScope::PREFER_LOCAL && system) {
                system->waitFor(std::chrono::hours(24));
                if (system->isOk()) {
                    // 本地结果已到手，不等直查来源跑完；已经回来的记下备查
                    recordDirectAnswers(system->lookup().address, true);
                    report.source = "系统";
                    report.note = "优先本地：采用系统解析结果，不等直查来源";
                    return system->lookup().address;
                }
                report.failures.push_back("系统：" + system->error());
            }

            // 等直查来源：都出结果，或者用完时间预算
            const auto deadline = std::chrono::steady_clock::now() + kDirectSourceBudget;
            for (const auto &result: results) {
                if (result->isDone()) {
                    continue;
                }
                const auto remaining =
                    std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
                if (remaining.count() <= 0) {
                    break;
                }
                result->waitFor(remaining);
            }

            // 按优先级取第一个成功的直查来源，同时记下其余来源的答案
            IPAddress address{};
            bool resolved = false;
            for (size_t i = 0; i < results.size(); ++i) {
                const auto &result = results[i];
                if (!result->isDone()) {
                    report.failures.push_back(names[i] + "：超时");
                } else if (!result->isOk()) {
                    report.failures.push_back(sourceName(i, *result) + "：" + result->error());
                } else if (!resolved) {
                    address = result->lookup().address;
                    report.source = sourceName(i, *result);
                    resolved = true;
                } else if (!(result->lookup().address == address)) {
                    report.others.push_back(sourceName(i, *result) + "=" + result->lookup().address.toIpStr());
                }
            }

            if (!resolved) {
                // 直查来源都没有结果：用系统解析器（它已经在后台查了；"优先本地"时它已经失败过）
                if (system) {
                    system->waitFor(std::chrono::hours(24));
                    if (!system->isOk()) {
                        throw std::runtime_error(system->error());
                    }
                    address = system->lookup().address;
                } else {
                    address = resolveWithPrefer(SystemLookup{resolver.system}, domain, prefer).address;
                }
                report.source = "系统";
            } else if (system) {
                // 直查已有结果。系统解析多半早就回来了（命中缓存只要几毫秒），最多再等一小会儿
                // 把它的答案一起记下：两边不一致说明系统缓存停在旧地址，排查时正需要这条
                system->waitFor(kSystemGracePeriod);
                if (system->isOk() && !(system->lookup().address == address)) {
                    report.others.push_back("系统=" + system->lookup().address.toIpStr());
                }
            }

            // 解析范围：结果为私网 IPv4 且"优先广域网"时改查公网 DNS，全部失败保留原结果
            if (scope == DnsScope::PREFER_LOCAL || !isPrivateIpv4(address)) {
                return address;
            }
            for (const auto &server: resolver.publicServers) {
                try {
                    const IPAddress publicAddress = resolver.direct(domain, IPAddress::IPv4, server);
                    report.others.push_back(report.source + "=" + address.toIpStr());
                    report.source = "公网DNS(" + server + ")";
                    report.note = "解析结果为私网地址，已改用公网 DNS";
                    return publicAddress;
                } catch (const std::exception &e) {
                    // 该服务器查询失败（超时/无记录）：换下一台，原因记进报告
                    report.failures.push_back("公网DNS(" + server + ")：" + e.what());
                }
            }
            report.note = "解析结果为私网地址，公网 DNS 也没有查到，保留该结果";
            return address;
        }

        AuthoritativeAnswer resolvePeerDomainAuthoritative(const std::string &domain, const DnsPrefer prefer,
                                                           const std::vector<std::string> &bootstrapServers) {
            // 与完整解析流程里的权威来源同一套查询、同一套地址族偏好
            const AuthoritativeLookup lookup{authoritativeQuery(), bootstrapServers};
            const Lookup result = resolveWithPrefer(lookup, domain, prefer);
            return AuthoritativeAnswer{result.address, result.server};
        }
    } // namespace Tools
} // namespace WireGuard
