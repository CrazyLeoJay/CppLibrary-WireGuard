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
 * 进程冻结恢复检测（纯函数，可单测）
 *
 * VEA 进程被系统冻结时其内部定时器停摆，恢复后第一个 tick 与上一个 tick 之间的
 * 开机时间会出现大跳变——以此判定"进程停摆后恢复"，这是唯一需要换 socket 的场景。
 *
 * Created on 2026/11/25.
 * @author leojay`fu
 */

/** 检测 tick 间隔（ms） */
export const RESUME_TICK_MS: number = 5000;

/**
 * 判定进程停摆的阈值：相邻两次 tick 的开机时间差 ≥ 该值
 * tick 自身只有 5s，跳变到 30s 以上只可能是进程被冻结或设备深度睡眠
 */
export const RESUME_STALL_MS: number = 30000;

/**
 * 判定进程是否停摆后恢复
 *
 * @param prevUptime 上一个 tick 的开机时间（ms）；首次 tick 传 undefined，只建基线
 * @param uptime 当前 tick 的开机时间（ms）
 * @param stallMs 停摆阈值（ms）
 */
export function isResumeStall(prevUptime?: number, uptime?: number, stallMs: number = RESUME_STALL_MS): boolean {
  if (prevUptime == undefined || uptime == undefined) {
    return false;
  }
  return uptime - prevUptime >= stallMs;
}
