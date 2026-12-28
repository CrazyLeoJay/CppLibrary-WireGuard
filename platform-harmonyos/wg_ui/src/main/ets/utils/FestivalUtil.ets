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
import { AppStorageV2, UIUtils } from '@kit.ArkUI';
import { WGSettingsPrefs } from 'wg_tunnel';

/** 节日种类：元旦 / 春节 */
export type FestivalKind = 'new_year' | 'spring';

/**
 * 春节（农历正月初一）公历日期表，键=年份、值=MM-DD。
 * 农历无内置换算，逐年在香港天文台公农历对照表查证后追加：
 * https://www.hko.gov.hk/gts/time/calendar/pdf.htm
 */
const SPRING_FESTIVAL_DAYS: Record<string, string> = {
  '2027': '02-06',
  '2028': '01-26',
  '2029': '02-13',
  '2030': '02-03',
  '2031': '01-23',
};

/** 当天的本地时区日期键（YYYY-M-D，与评论引导的已读键同款格式） */
export function festivalDayKey(d: Date): string {
  return `${d.getFullYear()}-${d.getMonth() + 1}-${d.getDate()}`;
}

/**
 * 判定某天是否节日（本地时区）：
 * 1 月 1 日=元旦；命中春节日期表=春节；其余返回 null。
 */
export function matchFestival(d: Date): FestivalKind | null {
  if (d.getMonth() === 0 && d.getDate() === 1) {
    return 'new_year';
  }
  const mm = `${d.getMonth() + 1}`.padStart(2, '0');
  const dd = `${d.getDate()}`.padStart(2, '0');
  return SPRING_FESTIVAL_DAYS[`${d.getFullYear()}`] === `${mm}-${dd}` ? 'spring' : null;
}

/**
 * 节日横幅全局状态（AppStorageV2 单例，主页与设置页直读、即时响应）。
 * 承载 debug 预览开关与本次会话的横幅隐藏状态；真实节日的展示与关闭
 * 记账不经过它（读 WGSettingsPrefs）。
 */
@ObservedV2
export class FestivalBannerState {
  /** debug 预览开关：无视日期强制显示主页节日横幅（仅 debug 构建生效） */
  @Trace preview: boolean = false;
  /** 本次会话内被点×隐藏的横幅（元旦/春节），点×即刻生效，应用重启后复位 */
  @Trace hiddenNewYear: boolean = false;
  @Trace hiddenSpring: boolean = false;
}

/** 全局单例（AppStorageV2 连接，UI 直读响应式，同 netProbeState 模式） */
export const festivalBannerState: FestivalBannerState =
  AppStorageV2.connect(FestivalBannerState, () => UIUtils.makeObserved(new FestivalBannerState()))!;

/** 应用启动时恢复 debug 预览开关（EntryAbility.onCreate 调用；偏好异步就绪后回填） */
export function restoreFestivalPreview(): void {
  WGSettingsPrefs.whenReady().then((): void => {
    festivalBannerState.preview = WGSettingsPrefs.getFestivalBannerPreview();
  });
}

/**
 * 清除节日横幅的全部「不再显示」状态（debug 调试用）：
 * 持久化的关闭日期 + 本次会话的隐藏标志，清除后横幅恢复显示。
 */
export function clearFestivalDismissals(): void {
  WGSettingsPrefs.setFestivalGreetingDismissedDay('');
  festivalBannerState.hiddenNewYear = false;
  festivalBannerState.hiddenSpring = false;
}
