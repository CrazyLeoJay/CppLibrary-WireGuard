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
 * 握手失联判定（判死裁决）
 *
 * 纯函数，不依赖 Device/Peer 实例：心跳线程每轮对每个 Peer 调用，便于单测。
 *
 * Created on 2026/11/25.
 * @author leojay`fu
 */

#ifndef WG_MAIN_TOOLS_PEER_STALE_H
#define WG_MAIN_TOOLS_PEER_STALE_H

#include "entity.h"

namespace WireGuard {
    namespace Tools {
        /** 失联窗口：超过该时长没有任何入站（数据/Keepalive/握手）视为失联 */
        constexpr auto PEER_STALE_WINDOW = std::chrono::minutes(2);

        /** 外发武装窗口：最近该时长内有握手/数据/心跳发出才参与判定 */
        constexpr auto PEER_STALE_ARM_WINDOW = std::chrono::seconds(50);

        /** 同一 Peer 两次判死处置的最小间隔 */
        constexpr auto PEER_STALE_ACTION_INTERVAL = std::chrono::seconds(120);

        /** 握手失联判定的裁决结果 */
        enum class StaleVerdict : uint8_t {
            Healthy,   // 近期有入站，链路健康
            NotArmed,  // 外发不活跃（keepalive=0 的空闲隧道）：无法区分空闲与失效，不判定
            Throttled, // 失联成立，但距上次处置不足节流窗口
            Stale,     // 外发活跃但长时间无入站：需要在原 socket 上重新握手
        };

        /**
         * 握手失联判定
         *
         * 空闲隧道（只发 keepalive、对端不发任何东西）里"长时间无入站"是常态，
         * 判死后的处置是重新握手而非重建——握手应答到达即恢复健康。
         *
         * @param now 当前时刻
         * @param lastInbound 最近一次入站时刻
         * @param lastOutbound 最近一次外发时刻
         * @param lastAction 上次判死处置时刻（从未处置传 TimePoint{}）
         * @return 裁决结果
         */
        inline StaleVerdict judgePeerStale(const TimePoint &now, const TimePoint &lastInbound,
                                           const TimePoint &lastOutbound, const TimePoint &lastAction) {
            if (now - lastInbound <= PEER_STALE_WINDOW) {
                return StaleVerdict::Healthy;
            }
            if (now - lastOutbound > PEER_STALE_ARM_WINDOW) {
                return StaleVerdict::NotArmed;
            }
            if (lastAction.time_since_epoch().count() != 0 && now - lastAction < PEER_STALE_ACTION_INTERVAL) {
                return StaleVerdict::Throttled;
            }
            return StaleVerdict::Stale;
        }
    }; // namespace Tools
}; // namespace WireGuard

#endif // WG_MAIN_TOOLS_PEER_STALE_H
