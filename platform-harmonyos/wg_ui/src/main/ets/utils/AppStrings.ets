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
import resourceManager from '@ohos.resourceManager';
import { LLog } from 'wg_tunnel';

const TAG = 'AppStrings';

/**
 * 应用字符串取值工具（多语言支持的非 UI 场景入口）
 *
 * 资源匹配遵循应用偏好语言/系统语言的统一规则（zh_CN/en_US/ru_RU 限定词目录，
 * base 为中文兜底）：
 * - UI 组件内的静态文案直接用 $r('app.string.xxx')——编译期绑定，语言切换后自动刷新；
 * - 本工具用于组件外与运行时拼接场景（toast、view_model、动态格式化文案），
 *   经 resourceManager 按名同步取值，与 $r 走同一套资源匹配。
 *
 * 参数化占位用定位式（%1$s / %1$d），args 按序填充。
 */
export class AppStrings {
  private static resMgr?: resourceManager.ResourceManager;

  /** 应用启动时注入 resourceManager（EntryAbility.onCreate） */
  static init(resMgr: resourceManager.ResourceManager): void {
    AppStrings.resMgr = resMgr;
  }

  /** 取普通字符串（toast/view_model 等）；未初始化或取值失败回落资源名，便于发现缺键 */
  static s(name: string): string {
    if (AppStrings.resMgr === undefined) {
      return name;
    }
    try {
      return AppStrings.resMgr.getStringByNameSync(name);
    } catch (e) {
      LLog.warn(TAG, `getStringByNameSync('${name}') 失败: ${(e as Error).message}`);
      return name;
    }
  }

  /** 取参数化格式串（占位 %1$s/%1$d，args 按序填充）；失败回落资源名 */
  static f(name: string, ...args: Array<string | number>): string {
    if (AppStrings.resMgr === undefined) {
      return name;
    }
    try {
      return AppStrings.resMgr.getStringByNameSync(name, ...args);
    } catch (e) {
      LLog.warn(TAG, `getStringByNameSync('${name}', ...) 失败: ${(e as Error).message}`);
      return name;
    }
  }
}
