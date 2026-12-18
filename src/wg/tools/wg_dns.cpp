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

#include "wg_dns.h"
#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <poll.h>
#include <random>
#include <stdexcept>
#include <vector>

#include "entity.h"
#include "WGException.h"
#include "tools/net_physical.h"

#ifdef _WIN32
#include <ws2tcpip.h>
#else
#include <sys/socket.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <sys/time.h>
#endif

namespace WireGuard {
    namespace DNS {
        namespace {
            constexpr size_t kDnsHeaderSize = 12;

            /** 一次查询的总等待时间：前 2 秒无应答重发一次，再等 2 秒 */
            constexpr int kQueryTimeoutMs = 4000;

            /** 读取报文里的大端 16 位数；越界返回 0 */
            uint16_t readUint16(const std::vector<uint8_t> &buf, const size_t off) {
                if (off + 2 > buf.size()) {
                    return 0;
                }
                // 字节先转成无符号数再移位：uint8_t 参与运算会被提升成有符号的 int
                return static_cast<uint16_t>((static_cast<unsigned>(buf[off]) << 8U) |
                                             static_cast<unsigned>(buf[off + 1]));
            }

            /** 读取报文里的大端 32 位数；越界返回 0 */
            uint32_t readUint32(const std::vector<uint8_t> &buf, const size_t off) {
                if (off + 4 > buf.size()) {
                    return 0;
                }
                return (static_cast<uint32_t>(buf[off]) << 24U) | (static_cast<uint32_t>(buf[off + 1]) << 16U) |
                       (static_cast<uint32_t>(buf[off + 2]) << 8U) | static_cast<uint32_t>(buf[off + 3]);
            }

            /**
             * 读取报文里的域名（支持压缩指针）
             *
             * @param buf 报文
             * @param off 入参是域名字段的起始位置，出参是域名字段之后的位置（跟过指针时是指针之后）
             * @param out 读到的域名：小写、不带结尾点
             * @return false=报文残缺，或压缩指针成环/指向后面
             */
            bool readDnsName(const std::vector<uint8_t> &buf, size_t &off, std::string &out) {
                out.clear();
                size_t pos = off;
                size_t end = 0; // 域名字段在原报文里占到的末尾；只在跟过指针时才需要
                int jumps = 0;
                for (int labels = 0; labels < 128; ++labels) {
                    if (pos >= buf.size()) {
                        return false;
                    }
                    const uint8_t len = buf[pos];
                    const unsigned flags = static_cast<unsigned>(len); // 无符号：下面要按位判断
                    if (len == 0) {
                        off = end == 0 ? pos + 1 : end;
                        return true;
                    }
                    if ((flags & 0xC0U) == 0xC0U) {
                        if (pos + 2 > buf.size()) {
                            return false;
                        }
                        const size_t target = ((static_cast<size_t>(len) & 0x3FU) << 8U) |
                                              static_cast<size_t>(buf[pos + 1]);
                        if (end == 0) {
                            end = pos + 2;
                        }
                        // 只允许向前跳：向后跳或跳数过多只会出现在畸形报文里
                        if (++jumps > 32 || target >= pos) {
                            return false;
                        }
                        pos = target;
                        continue;
                    }
                    if ((flags & 0xC0U) != 0U) {
                        return false; // 0x40/0x80 开头的标签不在 RFC1035 范围内
                    }
                    if (pos + 1 + len > buf.size()) {
                        return false;
                    }
                    if (!out.empty()) {
                        out += '.';
                    }
                    for (uint8_t i = 0; i < len; ++i) {
                        out += static_cast<char>(std::tolower(static_cast<unsigned char>(buf[pos + 1 + i])));
                    }
                    pos += 1 + len;
                }
                return false;
            }

            /**
             * 读一条资源记录
             * @param off 入参是记录的起始位置，出参是记录之后的位置
             * @return false=报文残缺
             */
            bool readDnsRecord(const std::vector<uint8_t> &buf, size_t &off, DnsRecord &record) {
                if (!readDnsName(buf, off, record.name)) {
                    return false;
                }
                if (off + 10 > buf.size()) {
                    return false;
                }
                record.type = readUint16(buf, off);
                record.klass = readUint16(buf, off + 2);
                record.ttl = readUint32(buf, off + 4);
                const uint16_t rdLength = readUint16(buf, off + 8);
                off += 10; // TYPE(2) CLASS(2) TTL(4) RDLENGTH(2)
                if (off + rdLength > buf.size()) {
                    return false;
                }
                const size_t rdata = off;
                off += rdLength;
                switch (record.type) {
                    case static_cast<uint16_t>(RecordType::A):
                        if (rdLength == 4) {
                            record.address.family = IPAddress::IPv4;
                            record.hasAddress = true;
                            // 网络字节序，与 sin_addr 一致
                            memcpy(&record.address.ip.ipv4, &buf[rdata], 4);
                        }
                        break;
                    case static_cast<uint16_t>(RecordType::AAAA):
                        if (rdLength == 16) {
                            record.address.family = IPAddress::IPv6;
                            record.hasAddress = true;
                            memcpy(record.address.ip.ipv6, &buf[rdata], 16);
                        }
                        break;
                    case static_cast<uint16_t>(RecordType::NS):
                    case static_cast<uint16_t>(RecordType::CNAME): {
                        // 目标名读不出来不影响其余记录：留空即可
                        size_t targetOff = rdata;
                        readDnsName(buf, targetOff, record.target);
                        break;
                    }
                    default:
                        break;
                }
                return true;
            }

            /** 本次查询的事务ID：随机取值，不用可预测的计数 */
            uint16_t newQueryId() {
                return static_cast<uint16_t>(std::random_device{}());
            }

            /** 作用域守卫：离开作用域时关闭 fd */
            struct FdCloser {
                int fd;
                ~FdCloser() {
                    if (fd >= 0) {
                        ::close(fd);
                    }
                }
            };

            /** 作用域守卫：离开作用域时释放 addrinfo */
            struct AddrInfoReleaser {
                addrinfo *info;
                ~AddrInfoReleaser() {
                    if (info != nullptr) {
                        freeaddrinfo(info);
                    }
                }
            };

            /**
             * 在已连接的 socket 上发送查询并等待本次查询的应答；到 resendAt 仍无应答就重发一次
             *
             * @param out 收到的应答（事务ID 已核对）
             * @return false=到 deadline 仍没有等到应答
             * @throws 发送失败、等待出错抛出异常
             */
            bool exchangeDns(const int fd, const std::vector<uint8_t> &query, const uint16_t queryId,
                             const std::string &server, const std::chrono::steady_clock::time_point &resendAt,
                             const std::chrono::steady_clock::time_point &deadline, DnsMessage &out) {
                uint8_t buffer[4096];
                for (int attempt = 0; attempt < 2; ++attempt) {
                    if (::send(fd, query.data(), query.size(), 0) != static_cast<ssize_t>(query.size())) {
                        throw WGException("向DNS服务器%s发送查询失败: errno=%d", server.c_str(), errno);
                    }
                    // 第一次等到重发时刻，第二次等到截止时刻
                    const auto waitUntil = attempt == 0 ? resendAt : deadline;
                    while (true) {
                        const auto now = std::chrono::steady_clock::now();
                        if (now >= waitUntil) {
                            break;
                        }
                        const long waitMs =
                            std::chrono::duration_cast<std::chrono::milliseconds>(waitUntil - now).count();
                        pollfd pollFd{fd, POLLIN, 0};
                        const int ready = poll(&pollFd, 1, static_cast<int>(std::max(waitMs, 1L)));
                        if (ready < 0) {
                            if (errno == EINTR) {
                                continue;
                            }
                            throw WGException("等待DNS服务器%s应答失败: errno=%d", server.c_str(), errno);
                        }
                        if (ready == 0) {
                            continue;
                        }
                        const auto n = recv(fd, buffer, sizeof(buffer), 0);
                        if (n < 0) {
                            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                                continue;
                            }
                            throw WGException("DNS服务器%s不可达: errno=%d", server.c_str(), errno);
                        }
                        if (n <= 0) {
                            continue;
                        }
                        // 不是本次查询的应答（ID 不符）就继续等
                        if (!parseDnsMessage(std::vector<uint8_t>(buffer, buffer + n), queryId, out)) {
                            continue;
                        }
                        return true;
                    }
                }
                return false;
            }
        } // namespace

        IPAddress readDomainToIp(const std::string &domain, const IPType &type) {
            addrinfo hints{};
            addrinfo *result = nullptr;

            if (type == IPV4) {
                hints.ai_family = AF_INET;
            } else {
                hints.ai_family = AF_INET6;
            }
            // hints.ai_family = AF_UNSPEC; // 所有类型

            hints.ai_socktype = SOCK_STREAM;
            hints.ai_protocol = IPPROTO_TCP;

            const int iResult = getaddrinfo(domain.c_str(), nullptr, &hints, &result);
            if (iResult != 0) {
                throw std::runtime_error("域名解析失败: " + std::string(gai_strerror(iResult)));
            }

            IPAddress ipAddress{};

            for (auto ptr = result; ptr != nullptr; ptr = ptr->ai_next) {
                if (ptr->ai_family == AF_INET) {
                    const auto ipv4 = reinterpret_cast<struct sockaddr_in *>(ptr->ai_addr);
                    ipAddress.family = IPAddress::IPv4;
                    ipAddress.ip.ipv4 = ipv4->sin_addr.s_addr;
                    break;
                } else if (ptr->ai_family == AF_INET6) {
                    const auto ipv6 = reinterpret_cast<struct sockaddr_in6 *>(ptr->ai_addr);
                    ipAddress.family = IPAddress::IPv6;
                    memcpy(ipAddress.ip.ipv6, ipv6->sin6_addr.s6_addr, sizeof(ipAddress.ip.ipv6));
                    break;
                }
            }

            freeaddrinfo(result);

            return ipAddress;
        }

        IPAddress readDomainToIpPreferIpv4(const std::string &domain) {
            addrinfo hints{};
            addrinfo *result = nullptr;
            hints.ai_family = AF_UNSPEC;
            hints.ai_socktype = SOCK_STREAM;
            hints.ai_protocol = IPPROTO_TCP;

            const int iResult = getaddrinfo(domain.c_str(), nullptr, &hints, &result);
            if (iResult != 0) {
                throw std::runtime_error("域名解析失败: " + std::string(gai_strerror(iResult)));
            }

            IPAddress ipAddress{};
            IPAddress ipv6Address{};
            bool foundIpv6 = false;

            for (auto ptr = result; ptr != nullptr; ptr = ptr->ai_next) {
                if (ptr->ai_family == AF_INET) {
                    const auto ipv4 = reinterpret_cast<struct sockaddr_in *>(ptr->ai_addr);
                    ipAddress.family = IPAddress::IPv4;
                    ipAddress.ip.ipv4 = ipv4->sin_addr.s_addr;
                    freeaddrinfo(result);
                    return ipAddress;
                } else if (ptr->ai_family == AF_INET6 && !foundIpv6) {
                    const auto ipv6 = reinterpret_cast<struct sockaddr_in6 *>(ptr->ai_addr);
                    ipv6Address.family = IPAddress::IPv6;
                    memcpy(ipv6Address.ip.ipv6, ipv6->sin6_addr.s6_addr, sizeof(ipv6Address.ip.ipv6));
                    foundIpv6 = true;
                }
            }

            freeaddrinfo(result);

            if (foundIpv6) {
                return ipv6Address;
            }

            throw std::runtime_error("域名解析失败: 未找到可用的IP地址");
        }

        std::vector<IPAddress> readDomainToIpAll(const std::string &domain) {
            addrinfo hints{};
            addrinfo *result = nullptr;
            hints.ai_family = AF_UNSPEC; // 所有类型
            hints.ai_socktype = SOCK_STREAM;
            hints.ai_protocol = IPPROTO_TCP;

            const int iResult = getaddrinfo(domain.c_str(), nullptr, &hints, &result);
            if (iResult != 0) {
                throw std::runtime_error("域名解析失败: " + std::string(gai_strerror(iResult)));
            }

            std::vector<IPAddress> addresses{};
            for (auto ptr = result; ptr != nullptr; ptr = ptr->ai_next) {
                if (ptr->ai_family == AF_INET) {
                    IPAddress ipAddress{};
                    const auto ipv4 = reinterpret_cast<struct sockaddr_in *>(ptr->ai_addr);
                    ipAddress.family = IPAddress::IPv4;
                    ipAddress.ip.ipv4 = ipv4->sin_addr.s_addr;
                    addresses.push_back(ipAddress);
                } else if (ptr->ai_family == AF_INET6) {
                    IPAddress ipAddress{};
                    const auto ipv6 = reinterpret_cast<struct sockaddr_in6 *>(ptr->ai_addr);
                    ipAddress.family = IPAddress::IPv6;
                    memcpy(ipAddress.ip.ipv6, ipv6->sin6_addr.s6_addr, sizeof(ipAddress.ip.ipv6));
                    addresses.push_back(ipAddress);
                }
            }

            freeaddrinfo(result);
            return addresses;
        }

        std::vector<uint8_t> buildDnsQuery(const uint16_t queryId, const std::string &domain, const uint16_t qtype,
                                           const bool recursionDesired) {
            std::vector<uint8_t> query;
            query.reserve(12 + domain.size() + 2 + 4 + 4);
            // Header：ID，FLAGS(RD 按参数)，QDCOUNT=1，ANCOUNT/NSCOUNT/ARCOUNT=0
            const unsigned id = static_cast<unsigned>(queryId);
            query.push_back(static_cast<uint8_t>(id >> 8U));
            query.push_back(static_cast<uint8_t>(id & 0xFFU));
            query.push_back(recursionDesired ? 0x01 : 0x00);
            query.push_back(0x00);
            query.push_back(0x00);
            query.push_back(0x01);
            query.push_back(0x00);
            query.push_back(0x00);
            query.push_back(0x00);
            query.push_back(0x00);
            query.push_back(0x00);
            query.push_back(0x00);
            // QNAME：标签长度前缀
            std::string label;
            for (size_t i = 0; i <= domain.size(); ++i) {
                if (i == domain.size() || domain[i] == '.') {
                    if (!label.empty()) {
                        query.push_back(static_cast<uint8_t>(label.size()));
                        query.insert(query.end(), label.begin(), label.end());
                        label.clear();
                    }
                } else {
                    label += domain[i];
                }
            }
            query.push_back(0x00); // QNAME结束符
            // QTYPE / QCLASS=IN
            const unsigned type = static_cast<unsigned>(qtype);
            query.push_back(static_cast<uint8_t>(type >> 8U));
            query.push_back(static_cast<uint8_t>(type & 0xFFU));
            query.push_back(0x00);
            query.push_back(0x01);
            return query;
        }

        bool parseDnsMessage(const std::vector<uint8_t> &response, const uint16_t queryId, DnsMessage &out) {
            if (response.size() < kDnsHeaderSize || readUint16(response, 0) != queryId) {
                return false;
            }
            const unsigned flags = static_cast<unsigned>(readUint16(response, 2));
            out = DnsMessage{};
            out.isResponse = (flags & 0x8000U) != 0U;
            if (!out.isResponse) {
                return false;
            }
            out.authoritativeAnswer = (flags & 0x0400U) != 0U;
            out.recursionAvailable = (flags & 0x0080U) != 0U;
            out.truncation = (flags & 0x0200U) != 0U;
            out.rcode = static_cast<uint8_t>(flags & 0x000FU);

            const uint16_t questionCount = readUint16(response, 4);
            size_t off = kDnsHeaderSize;
            std::string questionName;
            for (uint16_t q = 0; q < questionCount; ++q) {
                if (!readDnsName(response, off, questionName) || off + 4 > response.size()) {
                    return false;
                }
                off += 4; // QTYPE + QCLASS
            }

            std::vector<DnsRecord> *const sections[] = {&out.answers, &out.authority, &out.additional};
            for (size_t section = 0; section < 3; ++section) {
                const uint16_t count = readUint16(response, 6 + section * 2);
                for (uint16_t i = 0; i < count; ++i) {
                    DnsRecord record{};
                    if (!readDnsRecord(response, off, record)) {
                        return false;
                    }
                    sections[section]->push_back(record);
                }
            }
            return true;
        }

        bool parseDnsResponse(const std::vector<uint8_t> &response, const uint16_t queryId, const uint16_t qtype, // NOLINT(bugprone-easily-swappable-parameters)
                              IPAddress &out) {
            DnsMessage message{};
            if (!parseDnsMessage(response, queryId, message) || message.rcode != 0) {
                return false; // 事务ID不匹配 / 不是响应 / RCODE非0（NXDOMAIN等）
            }
            for (const auto &record: message.answers) {
                if (record.type == qtype && record.hasAddress) {
                    out = record.address;
                    return true;
                }
            }
            return false;
        }

        DnsMessage queryDnsServer(const std::string &name, const uint16_t qtype, const std::string &server,
                                  const bool recursionDesired, const int timeoutMs) {
            addrinfo hints{};
            hints.ai_family = AF_UNSPEC; // 服务器可以是 IPv4、IPv6，也可以是域名（由系统解析器转成地址）
            hints.ai_socktype = SOCK_DGRAM;
            addrinfo *serverAddrs = nullptr;
            if (getaddrinfo(server.c_str(), "53", &hints, &serverAddrs) != 0 || serverAddrs == nullptr) {
                throw WGException("DNS服务器地址解析失败: %s", server.c_str());
            }
            const AddrInfoReleaser addrReleaser{serverAddrs};
            int candidateCount = 0;
            for (const addrinfo *counted = serverAddrs; counted != nullptr; counted = counted->ai_next) {
                ++candidateCount;
            }

            const uint16_t queryId = newQueryId();
            const std::vector<uint8_t> query = buildDnsQuery(queryId, name, qtype, recursionDesired);
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
            std::string lastError;
            int index = 0;
            // 服务器是域名时会解析出多个地址（常见的是 IPv4、IPv6 各一个），逐个尝试：
            // 连不上的立即换下一个；时间预算按剩余个数均分，第一个地址不应答时还给后面的留机会。
            // 只有一个地址时它独占整个预算（前一半无应答重发一次）
            for (const addrinfo *candidate = serverAddrs; candidate != nullptr; candidate = candidate->ai_next, ++index) {
                const auto now = std::chrono::steady_clock::now();
                const long remainingMs =
                    std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
                if (remainingMs <= 0) {
                    break;
                }
                const auto share = std::chrono::milliseconds(std::max(remainingMs / (candidateCount - index), 200L));
                const auto addressDeadline = std::min(deadline, now + share);

                const int fd = socket(candidate->ai_family, SOCK_DGRAM, candidate->ai_protocol);
                if (fd < 0) {
                    lastError = "创建DNS socket失败: errno=" + std::to_string(errno);
                    continue;
                }
                const FdCloser fdCloser{fd};

                // VPN 已起时默认路由指向隧道：把查询绑到物理网络，隧道不通时也发得出去。
                // 绑不上（平台不支持/没有可用网络）就按默认路由发
                Tools::bindToPhysicalNetwork(fd);
                // 先 connect：内核只放行来自这个地址的应答
                if (connect(fd, candidate->ai_addr, candidate->ai_addrlen) < 0) {
                    // 这个地址在当前网络用不了（如没有 IPv6 路由）：换下一个
                    lastError = "连接DNS服务器" + server + "失败: errno=" + std::to_string(errno);
                    continue;
                }

                const auto resendAt = now + (addressDeadline - now) / 2;
                DnsMessage message{};
                try {
                    if (exchangeDns(fd, query, queryId, server, resendAt, addressDeadline, message)) {
                        if (message.truncation) {
                            throw WGException("DNS服务器%s的应答被截断", server.c_str());
                        }
                        return message;
                    }
                    lastError = "DNS服务器" + server + "应答超时";
                } catch (const std::exception &e) {
                    lastError = e.what();
                }
            }
            if (lastError.empty()) {
                lastError = "DNS服务器" + server + "应答超时";
            }
            throw WGException("%s", lastError.c_str());
        }

        IPAddress readDomainToIpFromDnsServer(const std::string &domain, const IPType &type,
                                              const std::string &dnsServer) {
            const uint16_t qtype = (type == IPV4) ? 1 : 28;
            const char *recordName = type == IPV4 ? "A" : "AAAA";
            DnsMessage message{};
            try {
                message = queryDnsServer(domain, qtype, dnsServer, true, kQueryTimeoutMs);
            } catch (const std::exception &e) {
                throw WGException("DNS服务器%s未返回%s记录（%s）", dnsServer.c_str(), recordName, e.what());
            }
            if (message.rcode != 0) {
                throw WGException("DNS服务器%s未返回%s记录（RCODE=%u）", dnsServer.c_str(), recordName,
                                  static_cast<unsigned>(message.rcode));
            }
            for (const auto &record: message.answers) {
                if (record.type == qtype && record.hasAddress) {
                    return record.address;
                }
            }
            throw WGException("DNS服务器%s未返回%s记录", dnsServer.c_str(), recordName);
        }
    }
} // WireGuardTools
