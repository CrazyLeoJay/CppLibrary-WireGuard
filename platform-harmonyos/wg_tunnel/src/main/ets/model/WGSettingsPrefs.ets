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
}

const KEYS: Record<string, preferences.ValueType> = {
  // 开发者模式默认值与构建模式一致（debug 默认开、release 默认关），用户切换后持久化覆盖
  'developer_mode': BuildProfile.DEBUG as preferences.ValueType,
  'default_filter_mode': 1 as preferences.ValueType, // 默认黑名单
  'custom_features_enabled': true as preferences.ValueType, // 默认启用
  // 好评引导（应用评论服务）：连接计数/询问配额/完成标记
  'review_connect_count': 0 as preferences.ValueType, // 累计成功连接次数（终身累计，不随版本重置）
  'review_last_ask_time': 0 as preferences.ValueType, // 上次轻询问时刻ms
  'review_ask_count': 0 as preferences.ValueType, // 累计轻询问次数
  'review_decline_count': 0 as preferences.ValueType, // 用户点「暂不」次数
  'review_done': false as preferences.ValueType, // 已评价或系统配额已尽（版本变化时重置）
  'review_done_version': '' as preferences.ValueType, // 完成时的版本号（版本升级后重置配额）
};

/**
 * 应用设置持久化工具（单例）
 *
 * 使用 @ohos.data.preferences 持久化轻量级设置项：
 * - developerMode: 开发者模式开关
 * - defaultFilterMode: 默认过滤模式（黑名单/白名单）
 * - customFeaturesEnabled: 付费（定制）功能启用开关（debug调试设置用）
 */
class WGSettingsPrefsImpl {
  private prefs: preferences.Preferences | undefined = undefined;
  private initialized: boolean = false;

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
    }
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

  /** 好评引导：累计成功连接次数（终身累计，不随版本重置） */
  getReviewConnectCount(): number {
    if (!this.prefs) {
      return 0;
    }
    return this.prefs.getSync('review_connect_count', 0) as number;
  }

  setReviewConnectCount(value: number): void {
    if (!this.prefs) {
      return;
    }
    this.prefs.putSync('review_connect_count', value);
    this.prefs.flushSync();
  }

  /** 好评引导：上次轻询问时刻ms（0=从未询问） */
  getReviewLastAskTime(): number {
    if (!this.prefs) {
      return 0;
    }
    return this.prefs.getSync('review_last_ask_time', 0) as number;
  }

  setReviewLastAskTime(value: number): void {
    if (!this.prefs) {
      return;
    }
    this.prefs.putSync('review_last_ask_time', value);
    this.prefs.flushSync();
  }

  /** 好评引导：累计轻询问次数 */
  getReviewAskCount(): number {
    if (!this.prefs) {
      return 0;
    }
    return this.prefs.getSync('review_ask_count', 0) as number;
  }

  setReviewAskCount(value: number): void {
    if (!this.prefs) {
      return;
    }
    this.prefs.putSync('review_ask_count', value);
    this.prefs.flushSync();
  }

  /** 好评引导：用户点「暂不」的次数 */
  getReviewDeclineCount(): number {
    if (!this.prefs) {
      return 0;
    }
    return this.prefs.getSync('review_decline_count', 0) as number;
  }

  setReviewDeclineCount(value: number): void {
    if (!this.prefs) {
      return;
    }
    this.prefs.putSync('review_decline_count', value);
    this.prefs.flushSync();
  }

  /** 好评引导：已完成标记（已评价或系统配额已尽，版本变化时由管理器重置） */
  getReviewDone(): boolean {
    if (!this.prefs) {
      return false;
    }
    return this.prefs.getSync('review_done', false) as boolean;
  }

  setReviewDone(value: boolean): void {
    if (!this.prefs) {
      return;
    }
    this.prefs.putSync('review_done', value);
    this.prefs.flushSync();
  }

  /** 好评引导：完成时所在版本号（''=未完成过） */
  getReviewDoneVersion(): string {
    if (!this.prefs) {
      return '';
    }
    return this.prefs.getSync('review_done_version', '') as string;
  }

  setReviewDoneVersion(value: string): void {
    if (!this.prefs) {
      return;
    }
    this.prefs.putSync('review_done_version', value);
    this.prefs.flushSync();
  }
}

export const WGSettingsPrefs = new WGSettingsPrefsImpl();
