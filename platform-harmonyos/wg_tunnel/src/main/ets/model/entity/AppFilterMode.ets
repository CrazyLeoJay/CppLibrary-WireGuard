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
 *
 */

/**
 * 应用过滤模式枚举
 * - NONE: 无过滤（默认）
 * - EXCLUDED: 黑名单，对应 VpnConfig.blockedApplications
 * - INCLUDED: 白名单，对应 VpnConfig.trustedApplications
 */
export enum AppFilterMode {
  NONE = 0,
  EXCLUDED = 1,
  INCLUDED = 2,
}

/**
 * 解析配置的生效过滤模式
 * - 优先取显式 appFilterMode 字段（黑/白名单两份列表独立保留后，数组非空不再等价于"已启用"；
 *   WGConfInterface 为 .ts 文件不能 import 枚举，字段以 number 承载，故入参收 number）
 * - 旧配置缺省该字段时，按数组推断（与历史行为一致，included 优先）
 */
export function resolveAppFilterMode(
  mode?: number,
  excludedApplications?: string[],
  includedApplications?: string[],
): AppFilterMode {
  if (mode !== undefined) {
    return mode as AppFilterMode;
  }
  if (includedApplications && includedApplications.length > 0) {
    return AppFilterMode.INCLUDED;
  }
  if (excludedApplications && excludedApplications.length > 0) {
    return AppFilterMode.EXCLUDED;
  }
  return AppFilterMode.NONE;
}
