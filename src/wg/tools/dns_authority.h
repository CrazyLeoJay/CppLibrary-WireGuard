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
 * 权威直查
 *
 * 向域名所属 zone 的权威服务器直接查询，绕开递归 DNS 与系统解析器的缓存。
 * DDNS 域名的记录 TTL 通常只有几百秒，家宽换 IP 后递归 DNS 还会把旧地址缓存到 TTL 到期；
 * 只有权威服务器手里的答案是最新的。
 *
 * 权威服务器怎么找：自域名逐级向上查 NS 记录（ros.ycble.com → ycble.com），这一步交给
 * 引导用的递归 DNS（NS 记录很少变，经它转手没有新鲜度问题）；找到后按 zone 缓存，
 * 之后每次直查只有一轮往返。
 *
 * Created on 2026/12/12.
 * @author leojay`fu
 */

#ifndef WG_MAIN_TOOLS_DNS_AUTHORITY_H
#define WG_MAIN_TOOLS_DNS_AUTHORITY_H

#include "entity.h"
#include "tools/wg_dns.h"

#include <map>
#include <mutex>
#include <string>
#include <vector>

namespace WireGuard {
    namespace Tools {
        /** 一次权威直查（发现权威服务器 + 查询）的总时间预算（毫秒） */
        constexpr int AUTHORITATIVE_QUERY_BUDGET_MS = 5000;

        /**
         * 自 domain 起逐级向上的 zone 候选
         * @return 自下而上，如 ros.ycble.com → ros.ycble.com、ycble.com；domain 不足两个标签时为空
         */
        std::vector<std::string> authoritativeZoneCandidates(const std::string &domain);

        /**
         * 权威直查器：按 zone 缓存权威服务器地址
         * 线程安全：缓存有锁，网络查询在锁外进行（并发时可能重复发现一次，结果一致）
         */
        class AuthoritativeDns {
        public:
            /**
             * 向 domain 所属 zone 的权威服务器直接查询
             *
             * 应答里只有 CNAME 而没有目标地址时（目标在别的 zone），对目标名重新查询，最多 3 跳。
             *
             * 发现权威服务器要查 NS 记录，这一步交给引导 DNS：依次询问，直到有人给出可用的应答。
             * 只认支持递归的服务器（RA=1）给出的答案。引导列表里混进权威服务器也没关系——
             * 用户填的「解析DNS」可能是台权威服务器（如阿里云给域名的 dns31.hichina.com），
             * 问它不归自己管的域名，它会回"不存在"，甚至回一条指错方向的 NS 记录；这些都不采信。
             *
             * @param domain 域名
             * @param addressFamily 要 IPv4 还是 IPv6 地址
             * @param bootstrapServers 用来查 NS 记录的引导 DNS，依次尝试。公共递归 DNS 排在前面最稳妥
             * @param answeredBy 可选：带回答案的那台权威服务器的地址（日志与界面展示用）
             * @throws 没有权威服务器、全部不应答、域名不存在、没有该族地址、超过时间预算时抛出异常
             */
            IPAddress resolve(const std::string &domain, IPAddress::Family addressFamily,
                              const std::vector<std::string> &bootstrapServers,
                              std::string *answeredBy = nullptr);

            /** 丢掉 domain 相关 zone 的缓存（权威服务器可能变了），下次重新发现 */
            void invalidate(const std::string &domain);

        private:
            struct Zone {
                std::vector<IPAddress> servers;
                TimePoint expiresAt{};
            };

            IPAddress resolveWithin(const std::string &domain, IPAddress::Family addressFamily,
                                    const std::vector<std::string> &bootstrapServers, const TimePoint &deadline,
                                    int depth, std::string *answeredBy);

            /** 取 domain 所属 zone 的权威服务器：先查缓存，没有再逐级向上发现 */
            Zone zoneFor(const std::string &domain, const std::vector<std::string> &bootstrapServers,
                         const TimePoint &deadline);

            /** 查 zone 的 NS 记录并解析出权威服务器地址；zone 没有自己的 NS（或没查到）时 servers 为空 */
            Zone discover(const std::string &zoneName, const std::vector<std::string> &bootstrapServers,
                          const TimePoint &deadline);

            std::mutex mutex_;
            std::map<std::string, Zone> zones_;
        };

        /** 进程内共享的权威直查器：各 Peer 的域名同属一个 zone 时共用缓存 */
        AuthoritativeDns &sharedAuthoritativeDns();
    } // namespace Tools
} // namespace WireGuard

#endif //WG_MAIN_TOOLS_DNS_AUTHORITY_H
