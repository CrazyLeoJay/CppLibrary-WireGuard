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
 * ICMP / ICMPv6 echo 代答
 *
 * 背景：HarmonyOS 按应用 uid 决定哪些流量进三方 VPN 的虚拟网卡，内核替本机生成的
 * 回包（ICMP echo reply、TCP RST）不在其中——发往本端隧道地址的 ping 有去无回，
 * 与 AllowedIPs、服务端配置无关。由核心在解密之后、写入网卡之前直接构造 echo reply
 * 发回对端，让本端在隧道地址上可被 ping 通（与桌面/路由器端内核的行为一致）。
 *
 * 纯函数，不依赖 Device，便于单测。
 *
 * Created on 2026/11/26.
 * @author leojay`fu
 */

#ifndef WG_MAIN_TOOLS_ICMP_ECHO_H
#define WG_MAIN_TOOLS_ICMP_ECHO_H

#include "entity.h"

#include <cstdint>
#include <vector>

namespace WireGuard {
    namespace Tools {
        /** 地址是否属于本端（隧道接口地址） */
        bool isOwnAddress(const IPAddress &address, const std::vector<IPAddress> &ownAddresses);

        /**
         * 为发往本端隧道地址的 ICMP/ICMPv6 echo request 构造 echo reply
         *
         * 只处理最简单的情形：目的地址是本端隧道地址、未分片、IPv4 无选项、IPv6 无扩展头、
         * 校验和正确的 echo request（code=0）。其余一律返回 false，由调用方照旧处理。
         *
         * @param request 收到的 IP 包（已解密、去掉加密填充）
         * @param len 包长
         * @param ownAddresses 本端隧道地址
         * @param reply 输出的 echo reply（IP 头 + ICMP）
         * @return true=命中并已构造回包；false=不是这种包
         */
        bool buildEchoReply(const uint8_t *request, size_t len, const std::vector<IPAddress> &ownAddresses,
                            std::vector<uint8_t> &reply);
    }; // namespace Tools
}; // namespace WireGuard

#endif // WG_MAIN_TOOLS_ICMP_ECHO_H
