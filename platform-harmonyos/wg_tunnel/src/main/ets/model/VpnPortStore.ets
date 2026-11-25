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
 * 本端端口记录（VEA 进程内读写）
 *
 * 记录每个配置在本次服务运行期间首次连接的本端端口；VEA 进程被系统重启、隧道非手动
 * 重建时据此在同一端口恢复 socket。用户手动开启时由 VpnSessionManager 清除对应记录。
 *
 * 用独立的 preferences 文件：主进程的 wg_settings 只在主进程读写，两进程各写各的文件，
 * 不存在双进程写同一文件互相覆盖的问题。
 *
 * Created on 2026/11/25.
 * @author leojay`fu
 */
import { preferences } from '@kit.ArkData';
import { common } from '@kit.AbilityKit';
import { LLog } from '../tools/LLog';

const TAG = 'VpnPortStore';
/** VEA 专用的端口记录文件 */
const PREFS_NAME = 'wg_vpn_port_record';

export class VpnPortStore {
  private prefs?: preferences.Preferences;

  /** 初始化（幂等）：失败不影响连接，本次按"无记录"处理 */
  init(context: common.Context): void {
    if (this.prefs != undefined) {
      return;
    }
    try {
      this.prefs = preferences.getPreferencesSync(context, { name: PREFS_NAME });
    } catch (e) {
      LLog.error(TAG, `端口记录初始化失败（本次按无记录处理）: ${JSON.stringify(e)}`);
    }
  }

  /** 读取已记录的首次连接端口；无记录返回 undefined */
  get(configId: number): number | undefined {
    try {
      const value = this.prefs?.getSync(this.key(configId), 0) as number;
      return value > 0 ? value : undefined;
    } catch (e) {
      LLog.warn(TAG, `读取端口记录失败: ${JSON.stringify(e)}`);
      return undefined;
    }
  }

  /** 记录/更新端口 */
  set(configId: number, port: number): void {
    try {
      this.prefs?.putSync(this.key(configId), port);
      this.prefs?.flushSync();
    } catch (e) {
      LLog.warn(TAG, `写入端口记录失败: ${JSON.stringify(e)}`);
    }
  }

  /** 清除记录（用户手动开启：下一次连接重新取首次连接端口） */
  clear(configId: number): void {
    try {
      this.prefs?.deleteSync(this.key(configId));
      this.prefs?.flushSync();
    } catch (e) {
      LLog.warn(TAG, `清除端口记录失败: ${JSON.stringify(e)}`);
    }
  }

  private key(configId: number): string {
    return `port_${configId}`;
  }
}
