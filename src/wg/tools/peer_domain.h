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
 * 域名端点维护（核心自愈）
 *
 * 对端端点由域名解析得到时（PeerConfig::domain 非空），核心自己负责在需要时重新解析
 * 域名并把端点恢复为解析结果，不依赖宿主：握手请求连续发出却没有任何成功握手，
 * 端点可能已不可达 → 重解析纠正；宿主在网络切换时也可发提醒。
 *
 * 【为什么靠重解析，而不是禁止漫游】手机在家连 WiFi 时，向路由器公网地址发起的握手
 * 经路由器 NAT 回流应答，响应来源是路由器的内网地址。WireGuard 的标准行为是漫游到这个
 * 来源，在家必须这样：实测有的路由器对"内网发往它自己公网地址"的握手会应答，之后的数据
 * 包却不回——不漫游的话握手能成、数据不通（2026-11-28 真机日志）。但漫游到内网地址后
 * 离开家，这个地址不可达，握手永远发不到对端（2026-11-27 真机两次卡死）——原先宿主按
 * 自己记录的公网地址判断"解析结果未变化"，从不去纠正已经漫游的端点。
 * 域名是端点的权威来源：重解析时拿解析结果与**当前端点**（可能已经漫游）比较，
 * 不同就恢复为解析结果。
 *
 * 触发判定是纯状态机（时钟由调用方传入），解析器由调用方注入，均便于单测。
 *
 * Created on 2026/11/28.
 * @author leojay`fu
 */

#ifndef WG_MAIN_TOOLS_PEER_DOMAIN_H
#define WG_MAIN_TOOLS_PEER_DOMAIN_H

#include "entity.h"

#include <chrono>
#include <functional>
#include <string>
#include <vector>

namespace WireGuard {
    namespace Tools {
        /** 握手请求连续发出这么多次仍没有成功握手，判定端点可能已不可达 */
        constexpr int DOMAIN_RESOLVE_HANDSHAKE_MISSES = 3;

        /** 重解析间隔的起始值：之后逐次翻倍（服务端真的不可达时，重解析同样得不到新地址） */
        constexpr auto DOMAIN_RESOLVE_MIN_GAP = std::chrono::seconds(30);

        /** 重解析间隔的上限 */
        constexpr auto DOMAIN_RESOLVE_MAX_GAP = std::chrono::seconds(300);

        /** 私网 IPv4：10/8、127/8、169.254/16、172.16~31、192.168/16 */
        inline bool isPrivateIpv4(const IPAddress &ip) {
            if (ip.family != IPAddress::IPv4) {
                return false;
            }
            // 网络字节序在内存中即大端：首字节是地址最高位 octet，与主机字节序无关
            const auto *bytes = reinterpret_cast<const uint8_t *>(&ip.ip.ipv4);
            const uint8_t a = bytes[0];
            const uint8_t b = bytes[1];
            return a == 10 || a == 127 || (a == 169 && b == 254) || (a == 192 && b == 168) ||
                   (a == 172 && b >= 16 && b <= 31);
        }

        /**
         * 域名解析器：实际查询由调用方注入
         * 生产环境见 makeSystemDomainResolver；测试注入假实现，不依赖网络
         */
        struct DomainResolver {
            /** 系统解析器；解析失败抛异常 */
            std::function<IPAddress(const std::string &domain, IPAddress::Family family)> system;
            /** 向指定 DNS 服务器直查；查询失败抛异常 */
            std::function<IPAddress(const std::string &domain, IPAddress::Family family,
                                    const std::string &dnsServer)> direct;
            /** 解析范围为"优先广域网"且系统解析为私网地址时，依次直查的公网 DNS */
            std::vector<std::string> publicServers;
        };

        /** 生产环境的解析器：系统解析器 + 公网 DNS（阿里/腾讯）直查 */
        DomainResolver makeSystemDomainResolver();

        /**
         * 按偏好与范围解析域名（与宿主侧 dnsResolveByMode 同一套策略）
         *
         * 偏好决定地址族的尝试顺序；范围只在结果为私网 IPv4 且"优先广域网"时生效：
         * 依次向公网 DNS 直查 A 记录，全部失败则保留系统解析结果。
         *
         * @param domain 域名
         * @param prefer 地址族偏好
         * @param scope 解析范围
         * @param resolver 解析器
         * @return 解析出的地址
         * @throws 解析失败（各路均失败）时抛出异常
         */
        inline IPAddress resolvePeerDomain(const std::string &domain, const DnsPrefer prefer, const DnsScope scope,
                                           const DomainResolver &resolver) {
            IPAddress ip{};
            switch (prefer) {
                case DnsPrefer::FORCE_IPV6:
                    ip = resolver.system(domain, IPAddress::IPv6);
                    break;
                case DnsPrefer::FORCE_IPV4:
                    ip = resolver.system(domain, IPAddress::IPv4);
                    break;
                case DnsPrefer::PREFER_IPV6:
                    try {
                        ip = resolver.system(domain, IPAddress::IPv6);
                    } catch (const std::exception &) {
                        ip = resolver.system(domain, IPAddress::IPv4);
                    }
                    break;
                case DnsPrefer::PREFER_IPV4:
                default:
                    try {
                        ip = resolver.system(domain, IPAddress::IPv4);
                    } catch (const std::exception &) {
                        ip = resolver.system(domain, IPAddress::IPv6);
                    }
                    break;
            }
            if (scope == DnsScope::PREFER_LOCAL || !isPrivateIpv4(ip)) {
                return ip;
            }
            for (const auto &server: resolver.publicServers) {
                try {
                    return resolver.direct(domain, IPAddress::IPv4, server);
                } catch (const std::exception &) {
                    // 该服务器查询失败（超时/无记录）：换下一台
                }
            }
            return ip;
        }

        /**
         * 域名重解析的触发策略（纯状态机，时钟由调用方传入）
         *
         * 握手请求连续失配达到阈值、且距上次重解析已过当前间隔才触发（首次不受限频）。
         * 握手成功时失配清零、间隔复位；每次发起重解析后间隔翻倍（不超过上限）——
         * 服务端真的不可达时，重解析同样得不到新地址，不必频繁查询。
         */
        class DomainResolvePolicy {
        public:
            /** 一次握手请求已成功发出 */
            void noteHandshakeSent() { ++handshakeMisses_; }

            /** 一次握手成功（收到通过校验的握手包） */
            void noteHandshakeOk() {
                handshakeMisses_ = 0;
                gap_ = DOMAIN_RESOLVE_MIN_GAP;
            }

            /** 握手请求连续失配达到阈值，且距上次重解析已过当前间隔 */
            bool shouldResolveForStaleHandshake(const TimePoint &now) const {
                return handshakeMisses_ >= DOMAIN_RESOLVE_HANDSHAKE_MISSES &&
                    (!hasResolved_ || now - lastResolveAt_ >= gap_);
            }

            /** 重解析已发起：记录时刻、失配清零，并把间隔翻倍 */
            void noteResolveIssued(const TimePoint &now) {
                hasResolved_ = true;
                lastResolveAt_ = now;
                handshakeMisses_ = 0;
                gap_ = std::min(gap_ * 2, DOMAIN_RESOLVE_MAX_GAP);
            }

        private:
            int handshakeMisses_ = 0;
            bool hasResolved_ = false; // 从未重解析过：触发不受间隔限制
            TimePoint lastResolveAt_{};
            std::chrono::seconds gap_{DOMAIN_RESOLVE_MIN_GAP};
        };

        /** 一次重解析请求：Peer 公钥 + 解析后是否强制握手（宿主提醒时强制，让对端学到当前端点） */
        struct DomainResolveRequest {
            PublicKey key{};
            bool forceHandshake = false;
        };
    }; // namespace Tools
}; // namespace WireGuard

#endif // WG_MAIN_TOOLS_PEER_DOMAIN_H
