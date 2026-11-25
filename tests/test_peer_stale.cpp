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
 * 握手失联判死裁决（tools/peer_stale.h）
 *
 * Created on 2026/11/25.
 * @author leojay`fu
 */

#include <gtest/gtest.h>

#include "tools/peer_stale.h"

namespace {
    using WireGuard::TimePoint;
    using WireGuard::Tools::judgePeerStale;
    using WireGuard::Tools::StaleVerdict;

    // 基准时刻远离 epoch：TimePoint{}（epoch）专门表示"从未处置过"
    constexpr TimePoint kBase = TimePoint{} + std::chrono::hours(1);

    TimePoint at(const long long seconds) {
        return kBase + std::chrono::seconds(seconds);
    }
} // namespace

TEST(PeerStaleTest, RecentInboundIsHealthyEvenWithoutOutbound) {
    // 近期有入站（握手应答/数据/keepalive都算）= 链路健康，与外发无关
    EXPECT_EQ(judgePeerStale(at(1000), at(1000 - 119), at(0), at(900)), StaleVerdict::Healthy);
    // 入站恰好 120s：窗口边界内仍算健康
    EXPECT_EQ(judgePeerStale(at(1000), at(880), at(990), at(900)), StaleVerdict::Healthy);
}

TEST(PeerStaleTest, StaleWhenNoInboundAndOutboundActive) {
    // 外发活跃（keepalive/握手/数据刚发出）但超过 120s 无任何入站：空闲隧道的常态
    EXPECT_EQ(judgePeerStale(at(1000), at(1000 - 121), at(1000 - 10), TimePoint{}), StaleVerdict::Stale);
    // 外发恰好 50s：武装窗口边界内仍参与判定
    EXPECT_EQ(judgePeerStale(at(1000), at(800), at(950), TimePoint{}), StaleVerdict::Stale);
}

TEST(PeerStaleTest, NotArmedWhenNoRecentOutbound) {
    // keepalive=0 且空闲：没有外发信号，无法区分空闲与失效，不判定
    EXPECT_EQ(judgePeerStale(at(1000), at(800), at(1000 - 51), TimePoint{}), StaleVerdict::NotArmed);
    EXPECT_EQ(judgePeerStale(at(1000), at(800), TimePoint{}, TimePoint{}), StaleVerdict::NotArmed);
}

TEST(PeerStaleTest, ThrottledWithinActionInterval) {
    // 失联成立，但 120s 内刚处置过（重新握手的应答还没到）：本次跳过
    EXPECT_EQ(judgePeerStale(at(1000), at(700), at(990), at(1000 - 119)), StaleVerdict::Throttled);
    // 节流窗口过后再次失联：重新处置
    EXPECT_EQ(judgePeerStale(at(1000), at(700), at(990), at(1000 - 120)), StaleVerdict::Stale);
}

TEST(PeerStaleTest, HealthyOutboundIdleTunnelIsNotArmedAfterKeepalivesStop) {
    // 入站新鲜时无论外发多久没动都健康（判死的第一顺位是入站）
    EXPECT_EQ(judgePeerStale(at(1000), at(999), at(0), at(999)), StaleVerdict::Healthy);
    // 入站过期且外发也过期：不武装（上一轮的处置时刻不影响结论）
    EXPECT_EQ(judgePeerStale(at(1000), at(700), at(0), at(900)), StaleVerdict::NotArmed);
}
