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

/**
 * 好评引导门槛策略（纯逻辑，零依赖，可 LocalUnit 单测）
 *
 * VPN 连接成功的「价值时刻」轻询问是否弹出，由四道门槛共同决定：
 * 体验门槛（成功连接次数）、频控门槛（两次询问最小间隔）、
 * 配额门槛（累计询问上限）、意愿门槛（拒绝次数上限 + 已完成标记）。
 */

/** 触发询问所需的最小累计成功连接次数（用户已充分体验核心价值） */
export const REVIEW_MIN_CONNECTS: number = 3;

/** 两次轻询问的最小间隔天数 */
export const REVIEW_INTERVAL_DAYS: number = 30;

/** 累计轻询问次数上限（达到后本版本周期内不再主动询问） */
export const REVIEW_MAX_ASKS: number = 3;

/** 用户点「暂不」次数上限（达到后永不再主动询问） */
export const REVIEW_MAX_DECLINES: number = 2;

/**
 * 是否应该弹出好评轻询问（纯逻辑，可单测）
 *
 * @param now 当前时刻ms
 * @param connectCount 累计成功连接次数（终身累计）
 * @param lastAskTime 上次询问时刻ms（0=从未询问）
 * @param askCount 累计询问次数
 * @param declineCount 用户拒绝次数
 * @param done 已完成（已评价或系统配额已尽）
 */
export function shouldAskReview(now: number, connectCount: number, lastAskTime: number,
  askCount: number, declineCount: number, done: boolean): boolean {
  if (done) {
    return false;
  }
  if (connectCount < REVIEW_MIN_CONNECTS) {
    return false;
  }
  if (declineCount >= REVIEW_MAX_DECLINES) {
    return false;
  }
  if (askCount >= REVIEW_MAX_ASKS) {
    return false;
  }
  if (lastAskTime > 0 && (now - lastAskTime) < REVIEW_INTERVAL_DAYS * 24 * 3600 * 1000) {
    return false;
  }
  return true;
}
