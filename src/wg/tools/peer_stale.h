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
 * 握手维护定时器（对齐官方 WireGuard 内核实现 drivers/net/wireguard/timers.c）
 *
 * 内核用每 Peer 5 个内核定时器 + 事件钩子驱动；本仓是心跳线程 5s 轮询，
 * 等价移植为：到期时刻由事件钩子武装（Peer::onXxx），每轮由纯函数
 * advanceOfficialTimers 裁决到期动作，副作用（发握手/清密钥/发心跳）由 Device 执行。
 *
 * 官方规则（wireguard.com/protocol + 内核 timers.c）：
 *  - timer_retransmit_handshake：握手请求发出后 REKEY_TIMEOUT+jitter 无应答 → 重传；
 *    重传次数超过 MAX_TIMER_HANDSHAKES（90/5=18）→ 放弃：清排队包、武装 540s 清零，
 *    直到下一次"非重传"触发（新数据缓存/持久心跳发送门/15s 规则）重新开始
 *  - timer_new_handshake：发出真实数据（不含心跳）后 (KEEPALIVE_TIMEOUT+REKEY_TIMEOUT)+jitter
 *    无任何认证回包 → 新握手（收到任何认证包即清除）——keepalive=0 的隧道靠这条自动重连
 *  - timer_send_keepalive（被动心跳）：收到真实数据后 KEEPALIVE_TIMEOUT 内没有发出过
 *    任何包 → 发空包（期间又收到数据则发完再顺延一轮）
 *  - timer_zero_key_material：距上次新会话派生超过 REJECT_AFTER_TIME*3（540s）→ 清零全部密钥材料
 *  - timer_persistent_keepalive：用户配置间隔的持久心跳由既有 heartbeatPacketSendWaitTime 承担
 *  - keep_key_fresh（send.c）：数据/心跳发出后，发起方会话龄超 REKEY_AFTER_TIME（120s）或
 *    计数超限 → 重握手；REJECT_AFTER_TIME（180s）后拒绝再用旧会话发任何包
 *    ——keepalive>0 的空闲隧道在服务端重启后靠这条自动重连（官方 Android 客户端同款）
 *
 * canDropHandshakeIndex 沿用 2026-11-28 真机修复：失联重握手的应答索引保留 grace 期。
 *
 * Created on 2026/11/25.
 * （2026-12-28 由自创失联判死改写为官方定时器规则）
 * @author leojay`fu
 */

#ifndef WG_MAIN_TOOLS_PEER_STALE_H
#define WG_MAIN_TOOLS_PEER_STALE_H

#include "entity.h"

namespace WireGuard {
    namespace Tools {
        /** 失联窗口：超过该时长没有任何入站（数据/Keepalive/握手）视为失联
         *  （现仅用于握手索引回收 canDropHandshakeIndex 与 Peer::isActive 旧判据） */
        constexpr auto PEER_STALE_WINDOW = std::chrono::minutes(2);

        /** 握手请求发出后留给应答的时间：超过即认为这次握手没有回音，其接收索引可以回收 */
        constexpr auto HANDSHAKE_REPLY_GRACE = std::chrono::seconds(15);

        /**
         * 本端握手请求登记的接收索引能否回收
         *
         * 对端活跃（失联窗口内有入站）时会话仍在用，不回收；对端失联时回收——但刚发出的
         * 握手请求所登记的索引要留给应答：失联状态下隧道能否恢复，靠的正是这次握手。
         * 心跳线程在同一轮里刚发完握手就做索引回收，不看这一条的话，应答永远对不上号
         * （2026-11-28 真机：失联后每 6 秒重发握手，应答全部"未找到远端Peer"）。
         *
         * @param now 当前时刻
         * @param lastInbound 最近一次入站时刻
         * @param lastHandshakeSent 最近一次握手请求发出的时刻
         * @return 能否回收
         */
        inline bool canDropHandshakeIndex(const TimePoint &now, const TimePoint &lastInbound,
                                          const TimePoint &lastHandshakeSent) {
            if (now - lastInbound <= PEER_STALE_WINDOW) {
                return false;
            }
            return now - lastHandshakeSent > HANDSHAKE_REPLY_GRACE;
        }

        // ===== 官方定时器轮询（内核 timers.c 等价） =====

        /** 一拍定时器快照（Peer 的定时器状态在 timersMutex_ 下读写） */
        struct OfficialTimerState {
            TimePoint retransmitDue{}; // timer_retransmit_handshake 到期时刻；epoch0=未武装
            TimePoint newHandshakeDue{}; // timer_new_handshake 到期时刻；epoch0=未武装
            TimePoint passiveKeepaliveDue{}; // timer_send_keepalive 到期时刻；epoch0=未武装
            bool needAnotherKeepalive{false}; // 被动心跳期间又收到数据：发完这轮顺延一轮
            int handshakeAttempts{0}; // 握手尝试计数（已发送次数，含首发；非重传触发时清零）
        };

        /** 到期动作位（一拍可能同时到期多个，Device 按位执行） */
        constexpr unsigned OT_NONE = 0u;
        constexpr unsigned OT_GIVE_UP = 0x1u; // 重传次数耗尽：放弃本轮（清排队包+武装540s清零）
        constexpr unsigned OT_RETRANSMIT = 0x2u; // 重传握手（重传触发：不清尝试计数）
        constexpr unsigned OT_NEW_HANDSHAKE = 0x4u; // 15s 无回包：新握手（非重传触发：清尝试计数）
        constexpr unsigned OT_PASSIVE_KEEPALIVE = 0x8u; // 被动心跳：发空包

        /** 本拍裁决结果 */
        struct OfficialTimerOutcome {
            OfficialTimerState next; // 下一拍状态（到期定时器已摘除；重传由 onHandshakeSent 重武装）
            unsigned actions{OT_NONE};
        };

        /**
         * 官方定时器一拍推进（纯函数，便于单测）
         *
         * 到期时刻在武装时已含官方抖动（0~333ms），这里只做到期比较。
         *
         * @param in 上一拍定时器状态
         * @param now 当前时刻
         * @return 下一拍状态 + 到期动作位
         */
        inline OfficialTimerOutcome advanceOfficialTimers(const OfficialTimerState &in, const TimePoint &now) {
            OfficialTimerOutcome out{};
            out.next = in;

            // 官方 give-up（timers.c:41-77）：重传次数耗尽。attempts 计已发送次数（含首发），
            // 超过 MAX_TIMER_HANDSHAKES 即第 19 发之后仍无应答（内核为第 20 发，同量级 ≈95s）
            if (out.next.retransmitDue != TimePoint{} && now >= out.next.retransmitDue) {
                if (out.next.handshakeAttempts > MAX_TIMER_HANDSHAKES) {
                    out.next.retransmitDue = TimePoint{};
                    out.actions |= OT_GIVE_UP;
                } else {
                    // 官方 retransmit 触发（timers.c:63-76）：重发握手；重传定时器由
                    // onHandshakeSent 在发送成功后重武装（失败则停，等下一次非重传触发）
                    out.next.retransmitDue = TimePoint{};
                    out.actions |= OT_RETRANSMIT;
                }
            }

            // 官方 new_handshake（timers.c:91-103）：真实数据发出后 (10+5)+jitter 无回包 → 新握手
            if (out.next.newHandshakeDue != TimePoint{} && now >= out.next.newHandshakeDue) {
                out.next.newHandshakeDue = TimePoint{};
                out.actions |= OT_NEW_HANDSHAKE;
            }

            // 官方 passive keepalive（timers.c:79-89）：收到数据 10s 未回包 → 发空包；
            // 期间又收到数据（need_another）则发完再顺延 10s
            if (out.next.passiveKeepaliveDue != TimePoint{} && now >= out.next.passiveKeepaliveDue) {
                out.next.passiveKeepaliveDue = out.next.needAnotherKeepalive
                                                   ? timePointAfter(now, std::chrono::nanoseconds(KEEPALIVE_TIMEOUT))
                                                   : TimePoint{};
                out.next.needAnotherKeepalive = false;
                out.actions |= OT_PASSIVE_KEEPALIVE;
            }

            return out;
        }
    }; // namespace Tools
}; // namespace WireGuard

#endif // WG_MAIN_TOOLS_PEER_STALE_H
