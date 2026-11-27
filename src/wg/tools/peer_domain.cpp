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
 * 域名端点维护（核心自愈）：生产环境的域名解析器
 *
 * 策略与触发判定见 tools/peer_domain.h。单独成文件是为了让头文件不依赖 wg_dns.h
 * （后者引入 conf_file.h），纯逻辑的单测不必链接配置文件解析。
 *
 * Created on 2026/11/28.
 * @author leojay`fu
 */

#include "tools/peer_domain.h"

#include "tools/wg_dns.h"

namespace WireGuard {
    namespace Tools {
        namespace {
            DNS::IPType toIpType(const IPAddress::Family family) {
                return family == IPAddress::IPv4 ? DNS::IPV4 : DNS::IPV6;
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
            return resolver;
        }
    } // namespace Tools
} // namespace WireGuard
