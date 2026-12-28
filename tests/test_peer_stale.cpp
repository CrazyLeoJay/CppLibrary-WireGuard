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
 * 官方握手维护定时器裁决（tools/peer_stale.h advanceOfficialTimers）
 *
 * 对齐内核 drivers/net/wireguard/timers.c：重传与放弃、15s 新握手、被动心跳。
 * 定时器的武装/摘除（事件钩子）在 Peer 内做，这里只测纯函数的状态推进。
 *
 * Created on 2026/11/25.
 * （2026-12-28 随官方定时器对齐重写）
 * @author leojay`fu
 */

#include <gtest/gtest.h>

#include "tools/peer_stale.h"

namespace {
    using WireGuard::TimePoint;
    using WireGuard::Tools::advanceOfficialTimers;
    using WireGuard::Tools::OfficialTimerState;
    using WireGuard::Tools::OT_GIVE_UP;
    using WireGuard::Tools::OT_NEW_HANDSHAKE;
    using WireGuard::Tools::OT_NONE;
    using WireGuard::Tools::OT_PASSIVE_KEEPALIVE;
    using WireGuard::Tools::OT_RETRANSMIT;

    // 基准时刻远离 epoch：TimePoint{}（epoch）专门表示"未武装/从未"
    constexpr TimePoint kBase = TimePoint{} + std::chrono::hours(1);

    TimePoint at(const long long seconds) {
        return kBase + std::chrono::seconds(seconds);
    }

    OfficialTimerState retransmitArmed(const int attempts, const long long dueIn) {
        OfficialTimerState s{};
        s.retransmitDue = at(dueIn);
        s.handshakeAttempts = attempts;
        return s;
    }
} // namespace

TEST(OfficialTimersTest, RetransmitFiresWithinAttemptLimit) {
    // 握手已发出且到期、尝试次数未超上限：重传（到期定时器摘除，由 onHandshakeSent 重武装）
    const auto out = advanceOfficialTimers(retransmitArmed(3, 1000), at(1000));
    EXPECT_EQ(out.actions, static_cast<unsigned>(OT_RETRANSMIT));
    EXPECT_EQ(out.next.retransmitDue, TimePoint{});
    EXPECT_EQ(out.next.handshakeAttempts, 3); // 重传触发不清计数（累计到放弃）
}

TEST(OfficialTimersTest, RetransmitNotDueBeforeDeadline) {
    const auto out = advanceOfficialTimers(retransmitArmed(3, 1005), at(1000));
    EXPECT_EQ(out.actions, static_cast<unsigned>(OT_NONE));
    EXPECT_EQ(out.next.retransmitDue, at(1005)); // 未到期保持武装
}

TEST(OfficialTimersTest, GiveUpAfterMaxAttempts) {
    // 尝试次数超过官方上限（MAX_TIMER_HANDSHAKES=18，即 19 发之后）：放弃本轮
    const auto out = advanceOfficialTimers(retransmitArmed(WireGuard::MAX_TIMER_HANDSHAKES + 1, 1000), at(1000));
    EXPECT_EQ(out.actions, static_cast<unsigned>(OT_GIVE_UP));
    EXPECT_EQ(out.next.retransmitDue, TimePoint{});
}

TEST(OfficialTimersTest, GiveUpBoundaryKeepsRetransmitting) {
    // 恰好在上限内（18 发）：仍重传，不放弃
    const auto out = advanceOfficialTimers(retransmitArmed(WireGuard::MAX_TIMER_HANDSHAKES, 1000), at(1000));
    EXPECT_EQ(out.actions, static_cast<unsigned>(OT_RETRANSMIT));
}

TEST(OfficialTimersTest, NewHandshakeAfterSilence) {
    // 15s 新握手定时器到期：新握手（非重传触发，调用方清尝试计数）
    OfficialTimerState s{};
    s.newHandshakeDue = at(1000);
    s.handshakeAttempts = 5;
    const auto out = advanceOfficialTimers(s, at(1000));
    EXPECT_EQ(out.actions, static_cast<unsigned>(OT_NEW_HANDSHAKE));
    EXPECT_EQ(out.next.newHandshakeDue, TimePoint{});
}

TEST(OfficialTimersTest, NewHandshakeKeepsArmedUntilDue) {
    OfficialTimerState s{};
    s.newHandshakeDue = at(1000);
    const auto out = advanceOfficialTimers(s, at(995));
    EXPECT_EQ(out.actions, static_cast<unsigned>(OT_NONE));
    EXPECT_EQ(out.next.newHandshakeDue, at(1000));
}

TEST(OfficialTimersTest, PassiveKeepaliveFiresOnceWithoutMoreData) {
    OfficialTimerState s{};
    s.passiveKeepaliveDue = at(1000);
    const auto out = advanceOfficialTimers(s, at(1000));
    EXPECT_EQ(out.actions, static_cast<unsigned>(OT_PASSIVE_KEEPALIVE));
    EXPECT_EQ(out.next.passiveKeepaliveDue, TimePoint{}); // 无顺延标记：发一次即停
    EXPECT_FALSE(out.next.needAnotherKeepalive);
}

TEST(OfficialTimersTest, PassiveKeepaliveExtendsWhenMoreDataArrived) {
    // 被动心跳期间又收到数据（need_another）：发完再顺延 10s
    OfficialTimerState s{};
    s.passiveKeepaliveDue = at(1000);
    s.needAnotherKeepalive = true;
    const auto out = advanceOfficialTimers(s, at(1000));
    EXPECT_EQ(out.actions, static_cast<unsigned>(OT_PASSIVE_KEEPALIVE));
    EXPECT_EQ(out.next.passiveKeepaliveDue, at(1010));
    EXPECT_FALSE(out.next.needAnotherKeepalive);
}

TEST(OfficialTimersTest, MultipleTimersDueSameRound) {
    // 一拍同时到期多个定时器：动作位合并，由 Device 按序执行
    OfficialTimerState s{};
    s.retransmitDue = at(1000);
    s.newHandshakeDue = at(1000);
    s.passiveKeepaliveDue = at(1000);
    s.handshakeAttempts = 2;
    const auto out = advanceOfficialTimers(s, at(1000));
    EXPECT_EQ(out.actions, static_cast<unsigned>(OT_RETRANSMIT | OT_NEW_HANDSHAKE | OT_PASSIVE_KEEPALIVE));
}

TEST(OfficialTimersTest, GiveUpAndPassiveKeepaliveSameRound) {
    // 放弃与被动心跳同拍：放弃摘除重传定时器，被动心跳照常发
    OfficialTimerState s{};
    s.retransmitDue = at(1000);
    s.passiveKeepaliveDue = at(1000);
    s.handshakeAttempts = WireGuard::MAX_TIMER_HANDSHAKES + 1;
    const auto out = advanceOfficialTimers(s, at(1000));
    EXPECT_EQ(out.actions, static_cast<unsigned>(OT_GIVE_UP | OT_PASSIVE_KEEPALIVE));
    EXPECT_EQ(out.next.retransmitDue, TimePoint{});
}

TEST(OfficialTimersTest, DisarmedTimersDoNothing) {
    const auto out = advanceOfficialTimers(OfficialTimerState{}, at(1000));
    EXPECT_EQ(out.actions, static_cast<unsigned>(OT_NONE));
}
