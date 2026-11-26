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
 * ICMP / ICMPv6 echo 代答（说明见 icmp_echo.h）
 *
 * Created on 2026/11/26.
 * @author leojay`fu
 */

#include "icmp_echo.h"

#include <cstring>
#include <netinet/in.h>

namespace WireGuard {
    namespace Tools {
        namespace {
            constexpr size_t kIpv4HeaderLen = 20;
            constexpr size_t kIpv6HeaderLen = 40;
            constexpr size_t kIcmpHeaderLen = 8;
            constexpr uint8_t kProtoIcmp = 1;
            constexpr uint8_t kProtoIcmpv6 = 58;
            constexpr uint8_t kIpv4EchoRequest = 8;
            constexpr uint8_t kIpv4EchoReply = 0;
            constexpr uint8_t kIpv6EchoRequest = 128;
            constexpr uint8_t kIpv6EchoReply = 129;
            /** 回包的 TTL / Hop Limit */
            constexpr uint8_t kReplyTtl = 64;
            /** IPv4 标志字段：More Fragments 位 */
            constexpr unsigned kIpv4FlagMoreFragments = 0x2000U;
            /** IPv4 片偏移：标志字段的低 13 位 */
            constexpr unsigned kIpv4FragmentOffsetMask = 0x1FFFU;
            /** IPv6 固定头内源/目的地址的偏移与长度 */
            constexpr size_t kIpv6SrcOffset = 8;
            constexpr size_t kIpv6DstOffset = 24;
            constexpr size_t kIpv6AddrLen = 16;

            /** 读网络序 16 位字段（memcpy 避免未对齐访问） */
            uint16_t read16(const uint8_t *p) {
                uint16_t value = 0;
                std::memcpy(&value, p, sizeof(value));
                return ntohs(value);
            }

            /** 写网络序 16 位字段 */
            void write16(uint8_t *p, const uint16_t value) {
                const uint16_t network = htons(value);
                std::memcpy(p, &network, sizeof(network));
            }

            /** 写网络序 32 位字段 */
            void write32(uint8_t *p, const uint32_t value) {
                const uint32_t network = htonl(value);
                std::memcpy(p, &network, sizeof(network));
            }

            /** 把一段数据的 16 位字累加进校验和（奇数尾字节按高 8 位计） */
            uint32_t addChecksum(const uint8_t *data, const size_t len, uint32_t sum) {
                size_t i = 0;
                for (; i + 1 < len; i += 2) {
                    sum += read16(data + i);
                }
                if (i < len) {
                    sum += static_cast<unsigned>(data[i]) * 256U;
                }
                return sum;
            }

            /** 进位折叠后取反 */
            uint16_t finalizeChecksum(uint32_t sum) {
                while ((sum >> 16U) != 0) {
                    sum = (sum & 0xFFFFU) + (sum >> 16U);
                }
                return static_cast<uint16_t>(~sum & 0xFFFFU);
            }

            /** Internet 校验和（RFC 1071）：对含正确校验和的报文重算得 0 */
            uint16_t inetChecksum(const uint8_t *data, const size_t len) {
                return finalizeChecksum(addChecksum(data, len, 0));
            }

            /** ICMPv6 校验和：伪首部（IPv6 头里的源/目的地址、上层包长、下一报头）+ ICMP 报文 */
            uint16_t icmpv6Checksum(const uint8_t *ipv6Header, const size_t icmpLen, const uint8_t *icmp) {
                uint8_t pseudo[40]{};
                std::memcpy(pseudo, ipv6Header + kIpv6SrcOffset, kIpv6AddrLen);
                std::memcpy(pseudo + kIpv6AddrLen, ipv6Header + kIpv6DstOffset, kIpv6AddrLen);
                write32(pseudo + 32, static_cast<uint32_t>(icmpLen));
                pseudo[39] = kProtoIcmpv6;
                const uint32_t sum = addChecksum(pseudo, sizeof(pseudo), 0);
                return finalizeChecksum(addChecksum(icmp, icmpLen, sum));
            }

            bool buildIpv4EchoReply(const uint8_t *request, const size_t len,
                                    const std::vector<IPAddress> &ownAddresses, std::vector<uint8_t> &reply) {
                if (len < kIpv4HeaderLen + kIcmpHeaderLen) {
                    return false;
                }
                // 带选项（IHL>5）或分片的包不代答：照旧交给内核
                if ((static_cast<unsigned>(request[0]) & 0x0FU) != 5U || request[9] != kProtoIcmp) {
                    return false;
                }
                const unsigned flagsAndOffset = read16(request + 6);
                if ((flagsAndOffset & kIpv4FragmentOffsetMask) != 0 || (flagsAndOffset & kIpv4FlagMoreFragments) != 0) {
                    return false;
                }
                const uint16_t total = read16(request + 2);
                // 总长小于 头+ICMP头（非法），或超出实际数据（截断包）
                if (total < kIpv4HeaderLen + kIcmpHeaderLen || total > len) {
                    return false;
                }
                IPAddress dst{};
                dst.family = IPAddress::IPv4;
                std::memcpy(&dst.ip.ipv4, request + 16, sizeof(dst.ip.ipv4));
                if (!isOwnAddress(dst, ownAddresses)) {
                    return false;
                }
                const uint8_t *icmp = request + kIpv4HeaderLen;
                const size_t icmpLen = total - kIpv4HeaderLen;
                if (icmp[0] != kIpv4EchoRequest || icmp[1] != 0 || inetChecksum(icmp, icmpLen) != 0) {
                    return false;
                }

                reply.assign(total, 0);
                uint8_t *ip = reply.data();
                ip[0] = 0x45;
                ip[1] = request[1]; // TOS 原样带回
                write16(ip + 2, total);
                // 标识 0、不分片
                ip[8] = kReplyTtl;
                ip[9] = kProtoIcmp;
                std::memcpy(ip + 12, request + 16, 4); // 源 = 请求的目的（本端隧道地址）
                std::memcpy(ip + 16, request + 12, 4); // 目的 = 请求的源

                uint8_t *icmpReply = reply.data() + kIpv4HeaderLen;
                std::memcpy(icmpReply, icmp, icmpLen);
                icmpReply[0] = kIpv4EchoReply;
                icmpReply[1] = 0;
                write16(icmpReply + 2, 0);
                write16(icmpReply + 2, inetChecksum(icmpReply, icmpLen));
                write16(ip + 10, 0);
                write16(ip + 10, inetChecksum(ip, kIpv4HeaderLen));
                return true;
            }

            bool buildIpv6EchoReply(const uint8_t *request, const size_t len,
                                    const std::vector<IPAddress> &ownAddresses, std::vector<uint8_t> &reply) {
                if (len < kIpv6HeaderLen + kIcmpHeaderLen) {
                    return false;
                }
                // 带扩展头的包不代答：照旧交给内核
                if (request[6] != kProtoIcmpv6) {
                    return false;
                }
                const uint16_t payloadLen = read16(request + 4);
                // 载荷长度小于 ICMP 头，或超出实际数据（截断包/巨型报文）
                if (payloadLen < kIcmpHeaderLen || kIpv6HeaderLen + payloadLen > len) {
                    return false;
                }
                IPAddress dst{};
                dst.family = IPAddress::IPv6;
                std::memcpy(dst.ip.ipv6, request + 24, sizeof(dst.ip.ipv6));
                if (!isOwnAddress(dst, ownAddresses)) {
                    return false;
                }
                const uint8_t *icmp = request + kIpv6HeaderLen;
                if (icmp[0] != kIpv6EchoRequest || icmp[1] != 0 || icmpv6Checksum(request, payloadLen, icmp) != 0) {
                    return false;
                }

                reply.assign(kIpv6HeaderLen + payloadLen, 0);
                uint8_t *ip = reply.data();
                ip[0] = 0x60;
                std::memcpy(ip + 1, request + 1, 3); // Traffic Class + Flow Label 原样带回
                write16(ip + 4, payloadLen);
                ip[6] = kProtoIcmpv6;
                ip[7] = kReplyTtl;
                std::memcpy(ip + 8, request + 24, 16); // 源 = 请求的目的（本端隧道地址）
                std::memcpy(ip + 24, request + 8, 16); // 目的 = 请求的源

                uint8_t *icmpReply = reply.data() + kIpv6HeaderLen;
                std::memcpy(icmpReply, icmp, payloadLen);
                icmpReply[0] = kIpv6EchoReply;
                icmpReply[1] = 0;
                write16(icmpReply + 2, 0);
                write16(icmpReply + 2, icmpv6Checksum(ip, payloadLen, icmpReply));
                return true;
            }
        } // namespace

        bool isOwnAddress(const IPAddress &address, const std::vector<IPAddress> &ownAddresses) {
            for (const IPAddress &own : ownAddresses) {
                if (own == address) {
                    return true;
                }
            }
            return false;
        }

        bool buildEchoReply(const uint8_t *request, const size_t len, const std::vector<IPAddress> &ownAddresses,
                            std::vector<uint8_t> &reply) {
            if (request == nullptr || len < 1 || ownAddresses.empty()) {
                return false;
            }
            const unsigned version = static_cast<unsigned>(request[0]) >> 4U;
            if (version == 4) {
                return buildIpv4EchoReply(request, len, ownAddresses, reply);
            }
            if (version == 6) {
                return buildIpv6EchoReply(request, len, ownAddresses, reply);
            }
            return false;
        }
    }; // namespace Tools
}; // namespace WireGuard
