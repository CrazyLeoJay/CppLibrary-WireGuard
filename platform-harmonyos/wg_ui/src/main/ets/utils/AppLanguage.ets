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
import { i18n } from '@kit.LocalizationKit';
import { LLog, WGSettingsPrefs } from 'wg_tunnel';

const TAG = 'AppLanguage';

/** 当前是否处于「跟随系统」模式（设置页菜单勾选/标签展示用） */
export class AppLanguage {
  static isFollowSystem(): boolean {
    return WGSettingsPrefs.getLanguageFollowSystem();
  }
}

/**
 * 应用语言管理（「跟随系统」的即时化实现）
 *
 * 背景：i18n.System.setAppPreferredLanguage('default') 恢复跟随系统必须冷启动生效，
 * 无法立即切换。故「跟随系统」实现为：
 * - 点击时立即把应用偏好语言设为「当前系统语言对应的翻译」（系统语言不在
 *   zh/en/ru 支持列表内则落中文），并持久化跟随标志；
 * - 每次应用启动（EntryAbility.onCreate 经 syncFollowSystemLanguageOnLaunch）
 *   若跟随标志为真，把偏好语言对齐到当前系统语言——弥补设置偏好后系统语言
 *   变化不再触发环境回调、运行中无法跟随的系统限制。
 * 点选具体语言则清跟随标志并固化偏好语言。
 */

/** 系统语言 → 应用偏好语言值（支持列表外回落中文） */
export function systemLangToAppPref(): string {
  const sys: string = i18n.System.getSystemLanguage();
  if (sys.startsWith('zh')) {
    return 'zh-CN';
  }
  if (sys.startsWith('en')) {
    return 'en-US';
  }
  if (sys.startsWith('ru')) {
    return 'ru-RU';
  }
  return 'zh-CN';
}

/**
 * 启动同步：跟随标志为真时，把应用偏好语言对齐到当前系统语言。
 * 在 EntryAbility.onCreate 调用；偏好未就绪时等 whenReady，不阻塞启动。
 */
export function syncFollowSystemLanguageOnLaunch(): void {
  WGSettingsPrefs.whenReady().then((): void => {
    if (!WGSettingsPrefs.getLanguageFollowSystem()) {
      return;
    }
    const want: string = systemLangToAppPref();
    const cur: string = i18n.System.getAppPreferredLanguage();
    // 族一致（前缀同语言）则无需动；'default' 或异族（系统语言变了）才设
    if (cur !== 'default' && cur.substring(0, 2) === want.substring(0, 2)) {
      return;
    }
    try {
      i18n.System.setAppPreferredLanguage(want);
      LLog.info(TAG, `跟随系统：偏好语言 ${cur} -> ${want}`);
    } catch (e) {
      LLog.warn(TAG, `启动同步语言失败: ${(e as Error).message}`);
    }
  });
}

/** 点选「跟随系统」：立即切到当前系统语言的翻译并置跟随标志 */
export function applyFollowSystemLanguage(): void {
  WGSettingsPrefs.setLanguageFollowSystem(true);
  try {
    i18n.System.setAppPreferredLanguage(systemLangToAppPref());
  } catch (e) {
    LLog.warn(TAG, `跟随系统切换失败: ${(e as Error).message}`);
  }
}

/** 点选具体语言：清跟随标志并固化偏好语言 */
export function applyAppLanguage(pref: string): void {
  WGSettingsPrefs.setLanguageFollowSystem(false);
  try {
    i18n.System.setAppPreferredLanguage(pref);
  } catch (e) {
    LLog.warn(TAG, `setAppPreferredLanguage('${pref}') 失败: ${(e as Error).message}`);
  }
}
