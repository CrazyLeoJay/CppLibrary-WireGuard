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

import { preferences } from '@kit.ArkData';
import { common } from '@kit.AbilityKit';
import { LLog } from '../tools/LLog';
import BuildProfile from '../../../../BuildProfile';

const TAG = 'WGSettingsPrefs';
const PREFS_NAME = 'wg_settings';

/** 持久化键定义 */
export interface SettingsKeys {
  developerMode: boolean;
  defaultFilterMode: number; // AppFilterMode 值：0=NONE, 1=EXCLUDED(黑名单), 2=INCLUDED(白名单)
  customFeaturesEnabled: boolean; // 付费（定制）功能启用开关，仅debug构建可关（模拟免费版）
  netProbeEnabled: boolean; // 连通性探针开关（设置页手动开关，所有构建可见，默认关闭）
}

const KEYS: Record<string, preferences.ValueType> = {
  // 开发者模式默认值与构建模式一致（debug 默认开、release 默认关），用户切换后持久化覆盖
  'developer_mode': BuildProfile.DEBUG as preferences.ValueType,
  'default_filter_mode': 1 as preferences.ValueType, // 默认黑名单
  'custom_features_enabled': true as preferences.ValueType, // 默认启用
  'net_probe_enabled': false as preferences.ValueType, // 默认关闭
  'review_connect_streak': 0 as preferences.ValueType, // 评论引导：连接成功累计（3次一展示）
  'review_last_show_day': '' as preferences.ValueType, // 评论引导：上次展示日（每天最多一次）
  'language_follow_system': true as preferences.ValueType, // 语言跟随系统（默认真；点具体语言后置假固化）
  'festival_greeting_dismissed_day': '' as preferences.ValueType, // 节日祝福：当天关闭日（当天不再显示）
  'festival_banner_preview': false as preferences.ValueType, // 节日横幅 debug 预览开关（仅 debug 构建生效）
};

/**
 * 应用设置持久化工具（单例）
 *
 * 使用 @ohos.data.preferences 持久化轻量级设置项：
 * - developerMode: 开发者模式开关
 * - defaultFilterMode: 默认过滤模式（黑名单/白名单）
 * - customFeaturesEnabled: 付费（定制）功能启用开关（debug调试设置用）
 * - netProbeEnabled: 连通性探针开关
 */
class WGSettingsPrefsImpl {
  private prefs: preferences.Preferences | undefined = undefined;
  private initialized: boolean = false;
  // readyResolve 必须先于 ready 声明：ready 的初始化器会同步给它赋值
  private readyResolve?: () => void = undefined;
  /** 首次初始化结束（成功或失败）后 resolve，供需要读偏好但早于就绪的调用方等待 */
  private readonly ready: Promise<void> = new Promise<void>((resolve: () => void) => {
    this.readyResolve = resolve;
  });

  /**
   * 初始化（在 Ability onCreate 中调用）
   */
  async init(context: common.Context): Promise<void> {
    if (this.initialized) {
      return;
    }
    try {
      this.prefs = await preferences.getPreferences(context, PREFS_NAME);
      this.initialized = true;
      LLog.info(TAG, 'WGSettingsPrefs initialized');
    } catch (e) {
      LLog.error(TAG, { error: e, message: 'Failed to init WGSettingsPrefs' });
    } finally {
      // 失败也结束等待：偏好不可用时各开关回落默认值，不让调用方一直挂着
      this.readyResolve?.();
    }
  }

  /**
   * 等待偏好就绪（已初始化时立即 resolve）
   *
   * init 是异步的：onCreate 里 init 之后同步读到的还是默认值。需要在启动阶段
   * 读取持久化开关的调用方（如连通性探针下发开关）先经此等待。
   */
  whenReady(): Promise<void> {
    return this.initialized ? Promise.resolve() : this.ready;
  }

  /**
   * 获取开发者模式开关（默认值与 BuildProfile.DEBUG 一致：debug 构建默认开）
   */
  getDeveloperMode(): boolean {
    if (!this.prefs) {
      return BuildProfile.DEBUG;
    }
    return this.prefs.getSync('developer_mode', BuildProfile.DEBUG) as boolean;
  }

  /**
   * 设置开发者模式开关
   */
  setDeveloperMode(value: boolean): void {
    if (!this.prefs) {
      return;
    }
    this.prefs.putSync('developer_mode', value);
    this.prefs.flushSync();
    LLog.info(TAG, `developerMode set to ${value}`);
  }

  /**
   * 获取付费（定制）功能启用开关（默认启用；仅debug调试设置可关）
   */
  getCustomFeaturesEnabled(): boolean {
    if (!this.prefs) {
      return true;
    }
    return this.prefs.getSync('custom_features_enabled', true) as boolean;
  }

  /**
   * 语言是否跟随系统（默认真）：
   * 真=每次启动把应用偏好语言对齐到当前系统语言（见 wg_ui AppLanguage）；
   * 假=用户已点选具体语言，固化不再跟随。
   */
  getLanguageFollowSystem(): boolean {
    if (!this.prefs) {
      return true;
    }
    return this.prefs.getSync('language_follow_system', true) as boolean;
  }

  setLanguageFollowSystem(value: boolean): void {
    if (!this.prefs) {
      return;
    }
    this.prefs.putSync('language_follow_system', value);
    this.prefs.flushSync();
    LLog.info(TAG, `languageFollowSystem set to ${value}`);
  }

  /**
   * 设置付费（定制）功能启用开关
   */
  setCustomFeaturesEnabled(value: boolean): void {
    if (!this.prefs) {
      return;
    }
    this.prefs.putSync('custom_features_enabled', value);
    this.prefs.flushSync();
    LLog.info(TAG, `customFeaturesEnabled set to ${value}`);
  }

  /**
   * 获取连通性探针开关（默认关闭）
   */
  getNetProbeEnabled(): boolean {
    if (!this.prefs) {
      return false;
    }
    return this.prefs.getSync('net_probe_enabled', false) as boolean;
  }

  /**
   * 设置连通性探针开关
   */
  setNetProbeEnabled(value: boolean): void {
    if (!this.prefs) {
      return;
    }
    this.prefs.putSync('net_probe_enabled', value);
    this.prefs.flushSync();
    LLog.info(TAG, `netProbeEnabled set to ${value}`);
  }

  /**
   * 获取默认过滤模式
   * @returns AppFilterMode 值（0=NONE, 1=EXCLUDED, 2=INCLUDED）
   */
  getDefaultFilterMode(): number {
    if (!this.prefs) {
      return 1; // 默认黑名单
    }
    return this.prefs.getSync('default_filter_mode', 1) as number;
  }

  /**
   * 设置默认过滤模式
   */
  setDefaultFilterMode(value: number): void {
    if (!this.prefs) {
      return;
    }
    this.prefs.putSync('default_filter_mode', value);
    this.prefs.flushSync();
    LLog.info(TAG, `defaultFilterMode set to ${value}`);
  }

  /** 评论引导：距上次展示期间的连接成功累计次数（达到阈值展示并清零） */
  getReviewConnectStreak(): number {
    if (!this.prefs) {
      return 0;
    }
    return this.prefs.getSync('review_connect_streak', 0) as number;
  }

  setReviewConnectStreak(value: number): void {
    if (!this.prefs) {
      return;
    }
    this.prefs.putSync('review_connect_streak', value);
    this.prefs.flushSync();
  }

  /** 评论引导：上次展示日期（本地时区 YYYY-MM-DD，''=从未），每天最多展示一次 */
  getReviewLastShowDay(): string {
    if (!this.prefs) {
      return '';
    }
    return this.prefs.getSync('review_last_show_day', '') as string;
  }

  setReviewLastShowDay(value: string): void {
    if (!this.prefs) {
      return;
    }
    this.prefs.putSync('review_last_show_day', value);
    this.prefs.flushSync();
  }

  /** 节日祝福：上次关闭日期（本地时区 YYYY-M-D，''=从未），当天不再显示 */
  getFestivalGreetingDismissedDay(): string {
    if (!this.prefs) {
      return '';
    }
    return this.prefs.getSync('festival_greeting_dismissed_day', '') as string;
  }

  setFestivalGreetingDismissedDay(value: string): void {
    if (!this.prefs) {
      return;
    }
    this.prefs.putSync('festival_greeting_dismissed_day', value);
    this.prefs.flushSync();
  }

  /** 节日横幅 debug 预览开关（默认关闭；仅 debug 构建生效，release 读到也不使用） */
  getFestivalBannerPreview(): boolean {
    if (!this.prefs) {
      return false;
    }
    return this.prefs.getSync('festival_banner_preview', false) as boolean;
  }

  setFestivalBannerPreview(value: boolean): void {
    if (!this.prefs) {
      return;
    }
    this.prefs.putSync('festival_banner_preview', value);
    this.prefs.flushSync();
  }
}

export const WGSettingsPrefs = new WGSettingsPrefsImpl();
