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
import resourceManager from '@ohos.resourceManager';
import { LLog } from './LLog';

const TAG = 'WgStrings';

/**
 * wg_tunnel 模块内字符串取值工具（多语言支持）
 *
 * 本 HAR 不能反向依赖 wg_ui 的 AppStrings，故自带同构实现：
 * attach（vpnKeepAliveManager.attach）时由宿主注入 resourceManager，
 * 之后通知/状态条/解析测试等用户可见文案按当前应用语言取值。
 * 未初始化或取值失败回落资源名，便于发现缺键。
 */
export class WgStrings {
  private static resMgr?: resourceManager.ResourceManager;

  /** 宿主注入 resourceManager（vpnKeepAliveManager.attach 调用） */
  static init(resMgr: resourceManager.ResourceManager): void {
    WgStrings.resMgr = resMgr;
  }

  /** 取普通字符串；未初始化或取值失败回落资源名 */
  static s(name: string): string {
    if (WgStrings.resMgr === undefined) {
      return name;
    }
    try {
      return WgStrings.resMgr.getStringByNameSync(name);
    } catch (e) {
      LLog.warn(TAG, `getStringByNameSync('${name}') 失败: ${(e as Error).message}`);
      return name;
    }
  }

  /** 取参数化格式串（占位 %1$s/%1$d，args 按序填充）；失败回落资源名 */
  static f(name: string, ...args: Array<string | number>): string {
    if (WgStrings.resMgr === undefined) {
      return name;
    }
    try {
      return WgStrings.resMgr.getStringByNameSync(name, ...args);
    } catch (e) {
      LLog.warn(TAG, `getStringByNameSync('${name}', ...) 失败: ${(e as Error).message}`);
      return name;
    }
  }
}
