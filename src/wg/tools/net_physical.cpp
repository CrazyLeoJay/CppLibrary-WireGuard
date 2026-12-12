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

#include "tools/net_physical.h"

#include "logs.h"

#ifdef __OHOS__
#include "network/netmanager/net_connection.h"
#endif

namespace WireGuard {
    namespace Tools {
#ifdef __OHOS__
        namespace {
            /** 有 INTERNET 能力、承载类型里不含 VPN 的网络 */
            bool isPhysicalNetwork(const NetConn_NetHandle &handle) {
                NetConn_NetCapabilities capabilities{};
                if (OH_NetConn_GetNetCapabilities(const_cast<NetConn_NetHandle *>(&handle), &capabilities) != 0) {
                    return false;
                }
                bool internet = false;
                for (int32_t i = 0; i < capabilities.netCapsSize && i < NETCONN_MAX_CAP_SIZE; ++i) {
                    internet = internet || capabilities.netCaps[i] == NETCONN_NET_CAPABILITY_INTERNET;
                }
                if (!internet) {
                    return false;
                }
                for (int32_t i = 0; i < capabilities.bearerTypesSize && i < NETCONN_MAX_BEARER_TYPE_SIZE; ++i) {
                    if (capabilities.bearerTypes[i] == NETCONN_BEARER_VPN) {
                        return false;
                    }
                }
                return true;
            }

            /** 选一个可用的物理网络：默认网络不是 VPN 时直接用它，否则在全部网络里找 */
            bool pickPhysicalNetwork(NetConn_NetHandle &out) {
                NetConn_NetHandle defaultNet{};
                if (OH_NetConn_GetDefaultNet(&defaultNet) == 0 && isPhysicalNetwork(defaultNet)) {
                    out = defaultNet;
                    return true;
                }
                NetConn_NetHandleList list{};
                if (OH_NetConn_GetAllNets(&list) != 0) {
                    return false;
                }
                for (int32_t i = 0; i < list.netHandleListSize && i < NETCONN_MAX_NET_SIZE; ++i) {
                    if (isPhysicalNetwork(list.netHandles[i])) {
                        out = list.netHandles[i];
                        return true;
                    }
                }
                return false;
            }
        } // namespace
#endif

        bool bindToPhysicalNetwork(const int fd) {
#ifdef __OHOS__
            NetConn_NetHandle net{};
            if (!pickPhysicalNetwork(net)) {
                LOG_WARN("没有可绑定的物理网络，DNS 查询按默认路由发送");
                return false;
            }
            const int32_t result = OH_NetConn_BindSocket(fd, &net);
            if (result != 0) {
                LOG_WARN("DNS socket 绑定物理网络失败（错误码 %{public}d），按默认路由发送", result);
                return false;
            }
            return true;
#else
            (void) fd;
            return false;
#endif
        }
    } // namespace Tools
} // namespace WireGuard
