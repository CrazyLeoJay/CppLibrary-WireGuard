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
 * DNS 查询 socket 的物理网络绑定
 *
 * App 自己发起的 DNS 查询（权威直查、向指定 DNS 直查）不能经过 VPN 隧道：隧道不通的时候
 * 恰恰最需要这次查询。VPN 已起时默认路由指向 tun，不绑定的 socket 会走隧道；
 * 这里把 socket 绑到一个非 VPN 的网络，查询从物理网络出去。
 *
 * 只在鸿蒙上生效（NDK 的 OH_NetConn_BindSocket，API 12 起）。其他平台没有这个问题，恒返回 false。
 * 绑定失败不影响调用方继续使用 socket（按默认路由发送）。
 *
 * Created on 2026/12/12.
 * @author leojay`fu
 */

#ifndef WG_MAIN_TOOLS_NET_PHYSICAL_H
#define WG_MAIN_TOOLS_NET_PHYSICAL_H

namespace WireGuard {
    namespace Tools {
        /**
         * 把 socket 绑定到物理网络
         * @param fd 尚未连接的 socket
         * @return true=已绑定；false=平台不支持、找不到可用的物理网络或绑定失败
         */
        bool bindToPhysicalNetwork(int fd);
    } // namespace Tools
} // namespace WireGuard

#endif //WG_MAIN_TOOLS_NET_PHYSICAL_H
