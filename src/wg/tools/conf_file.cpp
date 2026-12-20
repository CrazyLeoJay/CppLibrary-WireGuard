/**
 * Created by Leojay on 2026/4/22.
 *
 * @author leojay`fu
 * @email crazyleojay@163.com
 * @url https://github.com/CrazyLeoJay
 */

#include "conf_file.h"
#include "../crypto/crypto.h"
#include <sstream>
#include <algorithm>
#include <cstring>
#include <stdexcept>
#include <regex>

#include "WGException.h"
#include "wg_dns.h"

#include <algorithm>

#ifdef _WIN32
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

namespace WireGuard {
    namespace Tools {
        std::string trim(const std::string &str) {
            const auto start = str.find_first_not_of(" \t\n\r");
            const auto end = str.find_last_not_of(" \t\n\r");
            if (start == std::string::npos || end == std::string::npos) {
                return "";
            }
            return str.substr(start, end - start + 1);
        }

        /** 转小写（官方 wg 解析器对键名/节名大小写不敏感，strcasecmp 语义） */
        std::string toLower(const std::string &str) {
            std::string result = str;
            std::transform(result.begin(), result.end(), result.begin(), ::tolower);
            return result;
        }

        /**
         * 安全解析整数：非法字符串（如 "off"、空串）抛 WGException，防止 std 异常经 NAPI 逃逸
         */
        int parseIntOrThrow(const std::string &value, const std::string &field) {
            try {
                return std::stoi(value);
            } catch (const std::exception &) {
                throw WGException("%s 的值 (%s) 不是合法数字", field.c_str(), value.c_str());
            }
        }

        std::vector<std::string> split(const std::string &str, char delimiter) {
            std::vector<std::string> tokens;
            std::string token;
            std::istringstream tokenStream(str);
            while (std::getline(tokenStream, token, delimiter)) {
                token = trim(token);
                if (!token.empty()) {
                    tokens.push_back(token);
                }
            }
            return tokens;
        }

        bool isIPv4(const std::string &str) {
            sockaddr_in sa{};
            return inet_pton(AF_INET, str.c_str(), &(sa.sin_addr)) != 0;
        }

        bool isIPv6(const std::string &str) {
            sockaddr_in6 sa{};
            return inet_pton(AF_INET6, str.c_str(), &(sa.sin6_addr)) != 0;
        }

        bool isValidIPAddress(const std::string &str) {
            return isIPv4(str) || isIPv6(str);
        }

        bool isValidDomain(const std::string &str) {
            if (str.empty() || str.length() > 253) {
                return false;
            }
            std::regex domainRegex(
                R"(^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$)"
            );
            return std::regex_match(str, domainRegex);
        }

        bool isValidBase64Key(const std::string &str) {
            if (str.length() != 44) {
                return false;
            }
            std::regex base64Regex(R"(^[A-Za-z0-9+/]{43}[A-Za-z0-9+/=]$)");
            return std::regex_match(str, base64Regex);
        }

        /**
         * 密钥是否为空：32 字节全为 0 才算空
         * 不能只看首字节：合法密钥首字节为 0 的概率约 1/256，会被误判成没填
         */
        bool isEmptyKey(const WGKey &key) {
            return std::all_of(key.begin(), key.end(), [](uint8_t b) { return b == 0; });
        }

        IPAddress ipAddressForIpv4(const std::string &ipStr) {
            IPAddress addr{};
            addr.family = IPAddress::IPv4;
            const auto ret = inet_pton(AF_INET, ipStr.c_str(), &addr.ip.ipv4);
            if (ret != 1) {
                throw WGException("%s，转为Ip4 IP address 失败, ret=%d", ipStr.c_str(), ret);
            }
            return addr;
        }

        IPAddress ipAddressForIpv6(const std::string &ipStr) {
            IPAddress addr{};
            addr.family = IPAddress::IPv6;
            const auto ret = inet_pton(AF_INET6, ipStr.c_str(), addr.ip.ipv6);
            if (ret != 1) {
                throw WGException("%s，转为Ip6 IP address 失败, ret=%d", ipStr.c_str(), ret);
            }
            return addr;
        }

        bool isValidCIDR(const int cidr, const IPAddress::Family family) {
            if (family == IPAddress::Family::IPv4) {
                return cidr >= 0 && cidr <= 32;
            } else {
                return cidr >= 0 && cidr <= 128;
            }
        }

        bool isValidPort(uint32_t port) {
            return port > 0 && port <= 65535;
        }

        IPAddress parseIPAddress(const std::string &ipStr) {
            // 兼容本应用历史版本导出的带方括号 IPv6（如 [fd00::2]），剥括号后再判定
            std::string stripped = ipStr;
            if (stripped.size() >= 2 && stripped.front() == '[' && stripped.back() == ']') {
                stripped = stripped.substr(1, stripped.size() - 2);
            }
            IPAddress addr{};
            if (isIPv4(stripped)) {
                addr.family = IPAddress::IPv4;
                inet_pton(AF_INET, stripped.c_str(), &addr.ip.ipv4);
            } else if (isIPv6(stripped)) {
                addr.family = IPAddress::IPv6;
                inet_pton(AF_INET6, stripped.c_str(), addr.ip.ipv6);
            }
            return addr;
        }

        std::string ipToStr(const IPAddress &ip) {
            char buffer[INET6_ADDRSTRLEN];
            if (ip.family == IPAddress::IPv4) {
                inet_ntop(AF_INET, &ip.ip.ipv4, buffer, sizeof(buffer));
            } else {
                inet_ntop(AF_INET6, &ip.ip.ipv6, buffer, sizeof(buffer));
            }
            return std::string(buffer);
        }

        /**
         * IpAddressArea 序列化为官方 conf 片段（无方括号，IPv6 为裸地址）
         * 与 IpAddressArea::toIpStr() 的区别：后者经 IPAddress::toIpStr() 会给 IPv6 加 []
         */
        static std::string ipAreaToStr(const IpAddressArea &area) {
            if (area.cidr >= 0) {
                return ipToStr(area.address) + "/" + std::to_string(area.cidr);
            }
            // cidr为-1表示没有掩码，只输出IP，不补默认掩码
            return ipToStr(area.address);
        }

        WebSitePoint endpointForDomainOrIpStr(const std::string &endpointStr) {
            WebSitePoint result{};
            result.port = 80;
            const std::string &value = endpointStr;
            std::string host;
            uint32_t port = 80;
            SiteUrlType urlType = ERROR;

            // 判断：输入字符串是否为空
            if (value.empty()) {
                throw WGException("Endpoint 地址不能为空");
            }

            // 判断：是否为 [IPv6]:port 或 [IPv6] 的标准方括号 IPv6 格式
            if (value.front() == '[') {
                size_t closeBracket = value.find(']');
                // 判断：是否找不到闭合 ]，方括号不完整
                if (closeBracket == std::string::npos) {
                    throw WGException("Endpoint 格式错误，IPv6 方括号未闭合，当前值：%s", value.c_str());
                }
                host = value.substr(1, closeBracket - 1);
                // 判断：提取出的方括号内 IPv6 内容 trim 后是否为空
                if (trim(host).empty()) {
                    throw WGException("Endpoint 方括号内的 IPv6 地址为空，当前值：%s", value.c_str());
                }
                // 判断：方括号内的内容是否为合法 IPv6 地址
                if (!isIPv6(host)) {
                    throw WGException(
                        "Endpoint 方括号内的内容不是合法 IPv6 地址，方括号内容：%s，原值：%s",
                        host.c_str(), value.c_str());
                }
                urlType = IPv6;

                size_t afterBracket = closeBracket + 1;
                // 判断：] 之后是否还有内容需要处理（如 :端口）
                if (afterBracket < value.size()) {
                    // 判断：] 之后紧跟的字符是否为端口分隔符 :
                    if (value[afterBracket] != ':') {
                        throw WGException(
                            "Endpoint IPv6 方括号后只允许跟 :端口，当前值：%s", value.c_str());
                    }
                    std::string portStr = value.substr(afterBracket + 1);
                    // 判断：端口字符串是否为空（写了 : 但后面没跟端口号）
                    if (portStr.empty()) {
                        throw WGException("Endpoint 端口不能为空，当前值：%s", value.c_str());
                    }
                    try {
                        int parsedPort = std::stoi(portStr);
                        // 判断：解析出的端口是否在 1-65535 合法范围内
                        if (!isValidPort(static_cast<uint32_t>(parsedPort))) {
                            throw WGException(
                                "Endpoint 端口超出有效范围(1-65535)，当前端口值：%s，原值：%s",
                                portStr.c_str(), value.c_str());
                        }
                        port = static_cast<uint32_t>(parsedPort);
                    } catch (const std::invalid_argument &) {
                        throw WGException(
                            "Endpoint 端口格式非法，必须是数字，当前端口值：%s，原值：%s",
                            portStr.c_str(), value.c_str());
                    } catch (const std::out_of_range &) {
                        throw WGException(
                            "Endpoint 端口超出有效范围(1-65535)，当前端口值：%s，原值：%s",
                            portStr.c_str(), value.c_str());
                    }
                }
            } else {
                size_t colonCount = std::count(value.begin(), value.end(), ':');
                // 判断：冒号数 >= 2，疑似是 IPv6（整体或 IPv6:端口启发式格式）
                if (colonCount >= 2) {
                    // 判断：整个字符串是否本身就是合法的纯 IPv6 地址（无端口）
                    if (isIPv6(value)) {
                        host = value;
                        urlType = IPv6;
                    } else {
                        size_t lastColon = value.rfind(':');
                        std::string beforeColon = value.substr(0, lastColon);
                        std::string afterColon = value.substr(lastColon + 1);
                        bool portParsed = false;
                        // 判断：最后一段冒号后非空，且冒号前是合法 IPv6，尝试按 IPv6:端口 启发式拆分
                        if (!afterColon.empty() && isIPv6(beforeColon)) {
                            try {
                                int parsedPort = std::stoi(afterColon);
                                // 判断：启发式拆分后的端口号是否在 1-65535 合法范围
                                if (isValidPort(static_cast<uint32_t>(parsedPort))) {
                                    host = beforeColon;
                                    port = static_cast<uint32_t>(parsedPort);
                                    urlType = IPv6;
                                    portParsed = true;
                                } else {
                                    throw WGException(
                                        "Endpoint 端口超出有效范围(1-65535)，当前端口值：%s，原值：%s",
                                        afterColon.c_str(), value.c_str());
                                }
                            } catch (const std::invalid_argument &) {
                                throw WGException(
                                    "Endpoint 端口格式非法，必须是数字，当前端口值：%s，原值：%s",
                                    afterColon.c_str(), value.c_str());
                            } catch (const std::out_of_range &) {
                                throw WGException(
                                    "Endpoint 端口超出有效范围(1-65535)，当前端口值：%s，原值：%s",
                                    afterColon.c_str(), value.c_str());
                            }
                        }
                        // 判断：启发式拆分是否成功，否则抛出格式异常
                        if (!portParsed) {
                            throw WGException(
                                "Endpoint 无法解析为合法的 IPv6 地址或 IPv6:端口 格式，请改用 [IPv6]:端口 形式，当前值：%s",
                                value.c_str());
                        }
                    }
                    // 判断：冒号数恰好为 1 个，按 IPv4:端口 或 域名:端口 格式解析
                } else if (colonCount == 1) {
                    size_t colonPos = value.rfind(':');
                    host = value.substr(0, colonPos);
                    // 判断：冒号前的主机(IP/域名)部分 trim 后是否为空
                    if (trim(host).empty()) {
                        throw WGException(
                            "Endpoint 主机(IP/域名)部分为空，当前值：%s", value.c_str());
                    }
                    std::string portStr = value.substr(colonPos + 1);
                    // 判断：冒号后的端口字符串是否为空（写了 : 但无端口号）
                    if (portStr.empty()) {
                        throw WGException("Endpoint 端口不能为空，当前值：%s", value.c_str());
                    }
                    try {
                        int parsedPort = std::stoi(portStr);
                        // 判断：解析出的端口是否在 1-65535 合法范围内
                        if (!isValidPort(static_cast<uint32_t>(parsedPort))) {
                            throw WGException(
                                "Endpoint 端口超出有效范围(1-65535)，当前端口值：%s，原值：%s",
                                portStr.c_str(), value.c_str());
                        }
                        port = static_cast<uint32_t>(parsedPort);
                    } catch (const std::invalid_argument &) {
                        throw WGException(
                            "Endpoint 端口格式非法，必须是数字，当前端口值：%s，原值：%s",
                            portStr.c_str(), value.c_str());
                    } catch (const std::out_of_range &) {
                        throw WGException(
                            "Endpoint 端口超出有效范围(1-65535)，当前端口值：%s，原值：%s",
                            portStr.c_str(), value.c_str());
                    }
                    // 判断：冒号前的主机部分是否是合法 IPv4 地址
                    if (isIPv4(host)) {
                        urlType = IPv4;
                        // 判断：冒号前的主机部分是否是合法域名
                    } else if (isValidDomain(host)) {
                        urlType = Domain;
                    } else {
                        throw WGException(
                            "Endpoint 主机部分既不是合法 IPv4，也不是合法域名，主机值：%s，原值：%s",
                            host.c_str(), value.c_str());
                    }
                    // 冒号数 == 0：按纯 IPv4 或纯域名（无端口，默认 80）解析
                } else {
                    host = value;
                    // 判断：主机字符串 trim 后是否为空
                    if (trim(host).empty()) {
                        throw WGException("Endpoint 主机(IP/域名)部分为空，当前值：%s", value.c_str());
                    }
                    // 判断：主机是否为合法 IPv4 地址
                    if (isIPv4(host)) {
                        urlType = IPv4;
                        // 判断：主机是否为合法域名
                    } else if (isValidDomain(host)) {
                        urlType = Domain;
                    } else {
                        throw WGException(
                            "Endpoint 主机部分既不是合法 IPv4，也不是合法域名，主机值：%s，原值：%s",
                            host.c_str(), value.c_str());
                    }
                }
            }

            // 判断：最终解析出的主机部分 trim 后是否仍为空（防御性兜底）
            if (trim(host).empty()) {
                throw WGException("Endpoint 主机(IP/域名)部分解析为空，当前值：%s", value.c_str());
            }
            // 判断：SiteUrlType 是否仍为 ERROR（防御性兜底，避免所有分支漏赋值）
            if (urlType == ERROR) {
                throw WGException(
                    "Endpoint 无法识别主机类型（IPv4/IPv6/Domain），主机值：%s，原值：%s",
                    host.c_str(), value.c_str());
            }

            result.ipStrOrDomain = host;
            result.port = port;
            result.type = urlType;
            return result;
        }

        void validateConf(const WGConf &conf) {
            if (isEmptyKey(conf.inter.privateKey)) {
                throw WGException("Interface PrivateKey 不能为空");
            }

            if (conf.inter.ipAreas.empty()) {
                throw WGException("Interface Address 不能为空");
            }

            for (const auto &ipArea: conf.inter.ipAreas) {
                if (ipArea.address == IPAddress{}) {
                    throw WGException("Interface Address 不能为空");
                }

                if (ipArea.cidr != -1 && !isValidCIDR(ipArea.cidr, ipArea.address.family)) {
                    throw WGException("Interface Address CIDR 无效，IPv4 范围应为 0-32，IPv6 范围应为 0-128");
                }
            }

            for (const auto &dns: conf.inter.dns) {
                if (!isValidIPAddress(ipToStr(dns))) {
                    throw WGException("Interface DNS 地址格式无效: " + ipToStr(dns));
                }
            }


            if (conf.inter.ListenPort) {
                if (!isValidPort(*conf.inter.ListenPort)) {
                    throw WGException("Interface ListenerPort 值不合理: %s ", *conf.inter.ListenPort);
                }
            }


            if (conf.peers.empty()) {
                throw WGException("必须至少配置一个 Peer");
            }

            for (const auto &peer: conf.peers) {
                if (isEmptyKey(peer.publicKey)) {
                    throw WGException("Peer PublicKey 不能为空");
                }

                if (peer.endpoint.ipStrOrDomain.empty()) {
                    throw WGException("Peer Endpoint 地址不能为空");
                }

                if (!isValidIPAddress(peer.endpoint.ipStrOrDomain) &&
                    !isValidDomain(peer.endpoint.ipStrOrDomain)) {
                    throw WGException("Peer Endpoint 地址格式无效: " + peer.endpoint.ipStrOrDomain);
                }

                if (!isValidPort(peer.endpoint.port)) {
                    throw WGException("Peer Endpoint 端口无效，范围应为 1-65535");
                }

                if (peer.allowedIPs.empty()) {
                    throw WGException("Peer AllowedIPs 不能为空");
                }

                for (const auto &ip: peer.allowedIPs) {
                    if (ip.cidr == -1) {
                        throw WGException("Peer AllowedIPs CIDR 不能为空");
                    }
                    if (!isValidCIDR(ip.cidr, ip.address.family)) {
                        throw WGException("Peer AllowedIPs CIDR 无效，IPv4 范围应为 0-32，IPv6 范围应为 0-128");
                    }
                }

                if (peer.persistentKeepalive > 65535) {
                    throw WGException("Peer PersistentKeepalive 无效，最大值应为 65535");
                }
            }
        }

        /**
         * 没有换行的配置还原成多行：在每个段头和每个已知键名前补换行
         *
         * 从二维码或聊天窗口复制出来的配置，换行常被替换成空格，整份内容成了一行；
         * 按行解析时一行都识别不出，最后报「PrivateKey 不能为空」。
         * 只在内容里没有换行符（结尾的除外）时处理——这种输入原本必然解析失败，
         * 还原不会影响任何能正常解析的配置。
         *
         * 只认已知键名，不能见「词 =」就切：base64 密钥不含 + 和 / 时，整个密钥值正好是
         * 「一串字母数字加 =」，会被当成下一个键名切走。段头前有没有空白都可以；键名前必须有空白，
         * 否则它和前一个值连在一起，无从区分。# 注释延伸到下一个补换行的位置为止。
         */
        std::string restoreLineBreaks(const std::string &content) {
            const std::string body = trim(content);
            if (body.find('\n') != std::string::npos || body.find('\r') != std::string::npos) {
                return content;
            }
            // 键名表：本应用解析的键，加 wg-quick 的键（FwMark/Table/PreUp/PostUp/PreDown/PostDown/SaveConfig，导入时忽略）
            std::regex boundary(
                R"((\s*\[[A-Za-z]+\]|\s+(?:PrivateKey|PublicKey|PresharedKey|AllowedIPs|Endpoint|PersistentKeepalive|)"
                R"(Address|DNS|ListenPort|MTU|FwMark|Table|PreUp|PostUp|PreDown|PostDown|SaveConfig|)"
                R"(ExcludedApplications|IncludedApplications|ConfigName)[ \t]*=))",
                std::regex::icase);
            return std::regex_replace(content, boundary, "\n$1");
        }

        WGConf readConfFileToEntity(const std::string &content) {
            WGConf conf{};
            std::vector<std::shared_ptr<WGConfPeer> > peerPtrs;
            std::shared_ptr<WGConfPeer> currentPeer;
            bool inInterface = false;
            bool inPeer = false;

            std::istringstream stream(restoreLineBreaks(content));
            std::string line;

            auto addCurrentPeer = [&]() {
                if (currentPeer && !isEmptyKey(currentPeer->publicKey)) {
                    bool found = false;
                    for (const auto &peer: peerPtrs) {
                        if (peer->publicKey == currentPeer->publicKey) {
                            found = true;
                            break;
                        }
                    }
                    if (!found) {
                        peerPtrs.push_back(currentPeer);
                    }
                }
                currentPeer.reset();
            };

            while (std::getline(stream, line)) {
                line = trim(line);

                size_t commentPos = line.find('#');
                if (commentPos != std::string::npos) {
                    line = line.substr(0, commentPos);
                }
                line = trim(line);

                if (line.empty()) {
                    continue;
                }

                if (toLower(line) == "[interface]") {
                    addCurrentPeer();
                    inInterface = true;
                    inPeer = false;
                    continue;
                }

                if (toLower(line) == "[peer]") {
                    addCurrentPeer();
                    inInterface = false;
                    inPeer = true;
                    currentPeer = std::make_shared<WGConfPeer>();
                    continue;
                }

                size_t eqPos = line.find('=');
                if (eqPos == std::string::npos) {
                    continue;
                }

                std::string key = toLower(trim(line.substr(0, eqPos)));
                std::string value = trim(line.substr(eqPos + 1));

                if (inInterface) {
                    if (key == "privatekey") {
                        conf.inter.privateKey = crypto::base642Bin32Array(value);
                    } else if (key == "address") {
                        // 官方 conf 的 Address 支持逗号分隔多地址（v4/v6 双栈），split 已对每段 trim
                        std::vector<std::string> addrList = split(value, ',');
                        for (const auto &addrStr: addrList) {
                            IpAddressArea area{};
                            size_t slashPos = addrStr.find('/');
                            if (slashPos != std::string::npos) {
                                area.address = parseIPAddress(addrStr.substr(0, slashPos));
                                area.cidr = parseIntOrThrow(addrStr.substr(slashPos + 1), "Interface Address CIDR");
                            } else {
                                // 没有掩码属于正常情况，只解析IP，cidr保持-1表示没有掩码
                                area.address = parseIPAddress(addrStr);
                            }
                            conf.inter.ipAreas.push_back(area);
                        }
                    } else if (key == "dns") {
                        std::vector<std::string> dnsList = split(value, ',');
                        for (const auto &dns: dnsList) {
                            // 对齐官方 wg-quick：DNS 行可含搜索域（非IP条目），本应用不支持——跳过而非整包失败
                            // （判定前先剥历史带方括号格式，与 AllowedIPs 预校验一致）
                            std::string dnsEntry = dns;
                            if (dnsEntry.size() >= 2 && dnsEntry.front() == '[' && dnsEntry.back() == ']') {
                                dnsEntry = dnsEntry.substr(1, dnsEntry.size() - 2);
                            }
                            if (!isValidIPAddress(dnsEntry)) {
                                continue;
                            }
                            conf.inter.dns.push_back(parseIPAddress(dns));
                        }
                    } else if (key == "listenport") {
                        conf.inter.ListenPort =
                            std::make_shared<uint32_t>(parseIntOrThrow(value, "Interface ListenPort"));
                    } else if (key == "configname") {
                        conf.inter.configName = value;
                    } else if (key == "mtu") {
                        conf.inter.mtu = std::make_shared<uint32_t>(parseIntOrThrow(value, "Interface MTU"));
                    } else if (key == "excludedapplications") {
                        conf.inter.excludedApplications = split(value, ',');
                    } else if (key == "includedapplications") {
                        conf.inter.includedApplications = split(value, ',');
                    }
                } else if (inPeer && currentPeer) {
                    if (key == "publickey") {
                        currentPeer->publicKey = crypto::base642Bin32Array(value);
                    } else if (key == "endpoint") {
                        const WebSitePoint sitePoint = endpointForDomainOrIpStr(value);
                        currentPeer->endpoint = sitePoint;
                    } else if (key == "allowedips") {
                        std::vector<std::string> ipList = split(value, ',');
                        for (const auto &ipStr: ipList) {
                            // 先预校验地址合法性：parseIPAddress 对非法串返回全零 IPv4，
                            // 与合法的 0.0.0.0 不可区分，必须解析前拦截（兼容历史带方括号格式）
                            std::string ipPart = ipStr;
                            const size_t slashPos = ipStr.find('/');
                            if (slashPos != std::string::npos) {
                                ipPart = ipStr.substr(0, slashPos);
                            }
                            if (ipPart.size() >= 2 && ipPart.front() == '[' && ipPart.back() == ']') {
                                ipPart = ipPart.substr(1, ipPart.size() - 2);
                            }
                            if (!isIPv4(ipPart) && !isIPv6(ipPart)) {
                                throw WGException("Peer AllowedIPs 地址无效: %s", ipStr.c_str());
                            }
                            IpAddressArea area{};
                            if (slashPos != std::string::npos) {
                                area.address = parseIPAddress(ipStr.substr(0, slashPos));
                                area.cidr = parseIntOrThrow(ipStr.substr(slashPos + 1), "Peer AllowedIPs CIDR");
                            } else {
                                // 官方语义：AllowedIPs 无掩码时隐含主机路由（v4=/32、v6=/128）
                                area.address = parseIPAddress(ipStr);
                                area.cidr = (area.address.family == IPAddress::IPv6) ? 128 : 32;
                            }
                            currentPeer->allowedIPs.push_back(area);
                        }
                    } else if (key == "persistentkeepalive") {
                        // 官方接受 PersistentKeepalive = off（等同 0，不发心跳）
                        if (toLower(value) == "off") {
                            currentPeer->persistentKeepalive = 0;
                        } else {
                            currentPeer->persistentKeepalive =
                                static_cast<uint32_t>(parseIntOrThrow(value, "Peer PersistentKeepalive"));
                        }
                    } else if (key == "presharedkey") {
                        currentPeer->preSharedKey = std::make_shared<WGKey>(crypto::base642Bin32Array(value));
                    }
                }
            }

            addCurrentPeer();

            for (const auto &peer: peerPtrs) {
                conf.peers.push_back(*peer);
            }

            peerPtrs.clear();

            validateConf(conf);

            return conf;
        }

        DeviceRegisterConfig wgConfToDeviceRegisterConfig(const WGConf &conf) {
            DeviceRegisterConfig drc{};

            drc.client.device_name = conf.inter.configName;
            std::memcpy(drc.client.private_key.data(), conf.inter.privateKey.data(), PRIVATE_KEY_LEN);
            drc.client.listener_port = conf.inter.ListenPort;
            // 绑定地址取首个 IPv4（无 v4 则首个地址），保持旧单地址行为
            std::shared_ptr<IPAddress> bindAddress{};
            for (const auto &ipArea: conf.inter.ipAreas) {
                if (ipArea.address.family == IPAddress::IPv4) {
                    bindAddress = std::make_shared<IPAddress>(ipArea.address);
                    break;
                }
            }
            if (!bindAddress && !conf.inter.ipAreas.empty()) {
                bindAddress = std::make_shared<IPAddress>(conf.inter.ipAreas[0].address);
            }
            drc.client.bind_address = bindAddress;
            drc.client.excludedApplications = conf.inter.excludedApplications;
            drc.client.includedApplications = conf.inter.includedApplications;

            for (const auto &wgPeer: conf.peers) {
                PeerConfig pc{};
                std::memcpy(pc.public_key.data(), wgPeer.publicKey.data(), PUBLIC_KEY_LEN);

                if (wgPeer.endpoint.type == SiteUrlType::IPv4) {
                    pc.endpoint.address = ipAddressForIpv4(wgPeer.endpoint.ipStrOrDomain);
                } else if (wgPeer.endpoint.type == SiteUrlType::IPv6) {
                    pc.endpoint.address = ipAddressForIpv6(wgPeer.endpoint.ipStrOrDomain);
                } else if (wgPeer.endpoint.type == SiteUrlType::Domain) {
                    auto ips = DNS::readDomainToIpAll(wgPeer.endpoint.ipStrOrDomain);
                    if (!ips.empty()) {
                        pc.endpoint.address = ips[0];
                    }
                }
                pc.endpoint.port = static_cast<uint16_t>(wgPeer.endpoint.port);

                pc.allowedIps = wgPeer.allowedIPs;
                pc.keepaliveInterval = wgPeer.persistentKeepalive;

                if (wgPeer.preSharedKey) {
                    pc.pre_share_key = std::make_shared<SymmetricKey>();
                    std::memcpy(pc.pre_share_key->data(), wgPeer.preSharedKey->data(), SYMMETRIC_KEY_LEN);
                }

                drc.peers.push_back(pc);
            }

            return drc;
        }

        std::string wgConfToOfficialConfigStr(const WGConf &conf) {
            std::string str = "[Interface]";
            const auto inter = conf.inter;
            str += "\nPrivateKey=" + crypto::bin32Array2Base64(inter.privateKey);
            // 官方格式：多地址逗号连接，IPv6 为无方括号裸地址
            str += "\nAddress=";
            for (size_t i = 0; i < inter.ipAreas.size(); ++i) {
                if (i > 0) str += ",";
                str += ipAreaToStr(inter.ipAreas[i]);
            }

            if (!inter.dns.empty()) {
                str += "\nDNS=";
                int i = 0;
                for (auto dn: inter.dns) {
                    if (i > 0) str += ",";
                    str += ipToStr(dn);
                    ++i;
                }
            }
            if (inter.ListenPort) {
                str += "\nListenPort=" + std::to_string(*inter.ListenPort);
            }
            if (inter.mtu) {
                str += "\nMTU=" + std::to_string(*inter.mtu);
            }
            if (!inter.excludedApplications.empty()) {
                str += "\nExcludedApplications=";
                for (size_t i = 0; i < inter.excludedApplications.size(); ++i) {
                    if (i > 0) str += ",";
                    str += inter.excludedApplications[i];
                }
            }
            if (!inter.includedApplications.empty()) {
                str += "\nIncludedApplications=";
                for (size_t i = 0; i < inter.includedApplications.size(); ++i) {
                    if (i > 0) str += ",";
                    str += inter.includedApplications[i];
                }
            }

            for (const auto &peer: conf.peers) {
                str += "\n\n";
                str += peerToOfficialConfigStr(peer);
            }
            str += "\n";
            return str;
        }

        std::string peerToOfficialConfigStr(const WGConfPeer &peer) {
            std::string str = "[Peer]";

            str += "\nPublicKey=" + crypto::bin32Array2Base64(peer.publicKey);

            if (peer.preSharedKey) {
                str += "\nPresharedKey=" + crypto::bin32Array2Base64(*peer.preSharedKey);
            }

            if (!peer.allowedIPs.empty()) {
                str += "\nAllowedIPs=";
                int i = 0;
                for (const auto &ip: peer.allowedIPs) {
                    if (i > 0) str += ",";
                    str += ipAreaToStr(ip);
                    ++i;
                }
            }

            str += "\nEndpoint=" + peer.endpoint.toIpStr();

            if (peer.persistentKeepalive > 0) {
                str += "\nPersistentKeepalive=" + std::to_string(peer.persistentKeepalive);
            }

            return str;
        }
    }
} // WireGuardTools
