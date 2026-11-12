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

#ifndef WG_MAIN_CONFFILE_H
#define WG_MAIN_CONFFILE_H
#include <array>
#include <memory>
#include <string>
#include <vector>

#include "entity.h"
#include "wg_dns.h"

namespace WireGuard {
    namespace Tools {
        constexpr size_t WG_KEY_LEN = 32;
        using WGKey = std::array<uint8_t, WG_KEY_LEN>;

        enum SiteUrlType {
            ERROR = 0,
            IPv4 = 1, IPv6 = 2, Domain = 3,
        };

        /**
         * 网络站点地址，需要ip或者域名和端口
         * 主要表达可以访问的地址
         * 需要注意可以是 域名
         */
        struct WebSitePoint {
            std::string ipStrOrDomain; // ip地址或者域名
            uint32_t port; // 远程端口，没有默认80
            SiteUrlType type{ERROR};

            std::string toIpStr() const {
                if (type == SiteUrlType::IPv6) {
                    if (!ipStrOrDomain.empty() && ipStrOrDomain.front() == '[' && ipStrOrDomain.back() == ']') {
                        return ipStrOrDomain + ":" + std::to_string(port);
                    }
                    return "[" + ipStrOrDomain + "]" + ":" + std::to_string(port);
                }
                return ipStrOrDomain + ":" + std::to_string(port);
            }
        };

        struct WGConfInterface {
            std::string configName{};
            WGKey privateKey;
            std::vector<IpAddressArea> ipAreas; // 接口地址（官方 conf 的 Address 支持逗号分隔多地址，v4/v6 双栈）
            std::vector<IPAddress> dns;
            std::shared_ptr<uint32_t> ListenPort{nullptr}; // 监听端口
            std::shared_ptr<uint32_t> mtu{nullptr}; // 设置网络接口的最大传输单元（MTU）
            std::vector<std::string> excludedApplications; // 排除的应用包名列表
            std::vector<std::string> includedApplications; // 包含的应用包名列表
        };

        struct WGConfPeer {
            WGKey publicKey;
            WebSitePoint endpoint; // 要建立链接的站点地址
            std::vector<IpAddressArea> allowedIPs; // 需要路由的ip地址域
            uint32_t persistentKeepalive; // 保活时间
            std::shared_ptr<WGKey> preSharedKey{}; // 共享密钥，可能为null
        };

        /**
         * WireGuard 配置实体
         * demo：
         * [Interface]
         * PrivateKey = <你的客户端私钥>
         * Address = 10.0.0.2/24
         * DNS = 8.8.8.8, 1.1.1.1
         *
         * [Peer]
         * PublicKey = <服务器公钥>
         * Endpoint = your.server.com:51820
         * AllowedIPs = 0.0.0.0/0
         * PersistentKeepalive = 25
         *
         */
        struct WGConf {
            WGConfInterface inter;
            std::vector<WGConfPeer> peers;
        };

        bool isIPv4(const std::string &str);

        bool isIPv6(const std::string &str);

        bool isValidIPAddress(const std::string &str);

        bool isValidDomain(const std::string &str);

        bool isValidBase64Key(const std::string &str);

        IPAddress ipAddressForIpv4(const std::string &ipStr);

        IPAddress ipAddressForIpv6(const std::string &ipStr);

        /**
         * 转为无方括号的 IP 文本（官方 conf 格式：Address/DNS/AllowedIPs 均为裸 IPv6）
         * 注意与 IPAddress::toIpStr() 区分：后者对 IPv6 加 []，仅用于端点展示（[v6]:port）
         */
        std::string ipToStr(const IPAddress &ip);

        /**
         * 根据输入的域名或IP字符串（可附带端口）解析出 WebSitePoint
         * 支持格式：
         *   - IPv4: 192.168.1.1 或 192.168.1.1:51820
         *   - 域名: your.server.com 或 your.server.com:51820
         *   - IPv6(标准方括号): [2001:db8::1] 或 [2001:db8::1]:51820
         *   - IPv6(无括号启发式): 2001:db8::1:51820 / 2001:db8::1
         *
         * @param endpointStr endpoint字符串，如 "192.168.1.1:51820"、"[::1]:8080"
         * @return 解析后的 WebSitePoint，无端口默认 80
         */
        WebSitePoint endpointForDomainOrIpStr(const std::string &endpointStr);

        /**
         * 解析WireGuard 的 conf 文件内容，解析成实实体
         *
         * @param content conf WireGuard配置文件内容
         * @return 转化为数据实体
         */
        WGConf readConfFileToEntity(const std::string &content);

        DeviceRegisterConfig wgConfToDeviceRegisterConfig(const WGConf &conf);

        /**
         * 将读取的配置实体转换为官方配置文件格式
         *
         * @return 官方配置规则文件
         */
        std::string wgConfToOfficialConfigStr(const WGConf &conf);

        std::string peerToOfficialConfigStr(const WGConfPeer &peer);
    }
} // WireGuardTools

#endif //WG_MAIN_CONFFILE_H
