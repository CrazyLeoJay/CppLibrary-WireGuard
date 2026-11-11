/*
 * Copyright [2026] @github-crazyleojay (crazyleojay@163.com/gmail.com)
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
import { describe, it, expect } from '@ohos/hypium';
import {
  shouldAskReview,
  REVIEW_MIN_CONNECTS,
  REVIEW_INTERVAL_DAYS,
  REVIEW_MAX_ASKS,
  REVIEW_MAX_DECLINES,
} from '../main/ets/model/ReviewAskPolicy';

/**
 * 好评引导门槛策略（shouldAskReview）单元测试
 *
 * 被测对象为零依赖纯函数（../main/ets/model/ReviewAskPolicy.ets），
 * LocalUnit 引擎直接运行，无需 mock。
 * 四道门槛逐条验证：体验（连接次数）/ 频控（间隔天数）/ 配额（询问上限）/
 * 意愿（拒绝上限与完成标记），及门槛边界值与组合。
 */

const DAY_MS = 24 * 3600 * 1000;
const NOW = 1_700_000_000_000;

export default function reviewAskPolicyTest() {
  describe('ReviewAskPolicyTest', () => {
    // ===== 满足全部门槛的基线 =====
    it('shouldAskBase', 0, () => {
      // 连接数达门槛 + 从未询问 → 应询问
      expect(shouldAskReview(NOW, REVIEW_MIN_CONNECTS, 0, 0, 0, false)).assertTrue();
      // 连接数远超门槛仍可询问（配额未用尽时）
      expect(shouldAskReview(NOW, 100, 0, 0, 0, false)).assertTrue();
    });

    // ===== 体验门槛：成功连接次数 =====
    it('shouldAskConnectCountGate', 0, () => {
      // 边界：门槛-1 不问，门槛 本身可问
      expect(shouldAskReview(NOW, REVIEW_MIN_CONNECTS - 1, 0, 0, 0, false)).assertFalse();
      expect(shouldAskReview(NOW, REVIEW_MIN_CONNECTS, 0, 0, 0, false)).assertTrue();
      // 零连接不问
      expect(shouldAskReview(NOW, 0, 0, 0, 0, false)).assertFalse();
    });

    // ===== 频控门槛：两次询问最小间隔 =====
    it('shouldAskIntervalGate', 0, () => {
      // 上次询问距今不足间隔 → 不问（边界：间隔-1ms 不问）
      const lastAsk = NOW - (REVIEW_INTERVAL_DAYS * DAY_MS - 1);
      expect(shouldAskReview(NOW, REVIEW_MIN_CONNECTS, lastAsk, 1, 0, false)).assertFalse();
      // 昨天问过 → 不问
      expect(shouldAskReview(NOW, REVIEW_MIN_CONNECTS, NOW - DAY_MS, 1, 0, false)).assertFalse();
      // 距上次询问恰好满间隔 → 可问（边界含等号）
      const lastAskExactly = NOW - REVIEW_INTERVAL_DAYS * DAY_MS;
      expect(shouldAskReview(NOW, REVIEW_MIN_CONNECTS, lastAskExactly, 1, 0, false)).assertTrue();
      // lastAskTime=0 表示从未询问 → 不受频控限制
      expect(shouldAskReview(NOW, REVIEW_MIN_CONNECTS, 0, 0, 0, false)).assertTrue();
    });

    // ===== 配额门槛：累计询问上限 =====
    it('shouldAskQuotaGate', 0, () => {
      // 询问次数达到上限 → 不问（即使间隔早已满足）
      const longAgo = NOW - 10 * REVIEW_INTERVAL_DAYS * DAY_MS;
      expect(shouldAskReview(NOW, REVIEW_MIN_CONNECTS, longAgo, REVIEW_MAX_ASKS, 0, false)).assertFalse();
      // 上限-1 次且间隔满足 → 仍可问
      expect(shouldAskReview(NOW, REVIEW_MIN_CONNECTS, longAgo, REVIEW_MAX_ASKS - 1, 0, false)).assertTrue();
    });

    // ===== 意愿门槛：拒绝次数与完成标记 =====
    it('shouldAskDeclineGate', 0, () => {
      const longAgo = NOW - 10 * REVIEW_INTERVAL_DAYS * DAY_MS;
      // 拒绝达到上限 → 永不再问
      expect(shouldAskReview(NOW, REVIEW_MIN_CONNECTS, longAgo, 1, REVIEW_MAX_DECLINES, false)).assertFalse();
      // 拒绝上限-1 → 仍可问
      expect(shouldAskReview(NOW, REVIEW_MIN_CONNECTS, longAgo, 1, REVIEW_MAX_DECLINES - 1, false)).assertTrue();
    });

    it('shouldAskDoneGate', 0, () => {
      // 已完成（已评价/系统配额尽）→ 一票否决，其余条件全满足也不问
      expect(shouldAskReview(NOW, 999, 0, 0, 0, true)).assertFalse();
    });

    // ===== 多门槛组合：最严门槛生效 =====
    it('shouldAskCombinedGates', 0, () => {
      // 连接够但间隔内 → 不问
      expect(shouldAskReview(NOW, 999, NOW - DAY_MS, 1, 0, false)).assertFalse();
      // 间隔够但连接不足 → 不问
      expect(shouldAskReview(NOW, 1, 0, 0, 0, false)).assertFalse();
      // 连接够+间隔够+配额够+拒绝未满 → 问
      const longAgo = NOW - 10 * REVIEW_INTERVAL_DAYS * DAY_MS;
      expect(shouldAskReview(NOW, REVIEW_MIN_CONNECTS, longAgo, REVIEW_MAX_ASKS - 1,
        REVIEW_MAX_DECLINES - 1, false)).assertTrue();
      // 任一门槛不满足即否决：done叠加其他全满足
      expect(shouldAskReview(NOW, REVIEW_MIN_CONNECTS, longAgo, REVIEW_MAX_ASKS - 1,
        REVIEW_MAX_DECLINES - 1, true)).assertFalse();
    });
  });
}
