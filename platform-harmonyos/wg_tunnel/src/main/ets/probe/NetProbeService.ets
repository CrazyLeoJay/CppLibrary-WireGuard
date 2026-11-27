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
 * 连通性探针【独立服务】
 *
 * 设置页「连通性探针」开关的落地处：持有 NetProbeServer，按开关启停。跑在应用主进程，
 * 不依附 VPN 进程，VPN 没连接也可以单独打开。
 *
 * - restore：应用启动时按持久化的开关恢复（开关上次是开的，重启应用后自动继续）
 * - setEnabled：设置页切换（持久化并立即启停）
 * - stop：应用进程销毁时停服务（不动持久化的开关）
 *
 * 【后台限制】主进程退到后台可能被系统冻结，冻结期间不响应；回到前台或长时任务
 * 保活期间正常。要测锁屏下的可达性，需保证主进程在运行。
 *
 * Created on 2026/11/27.
 * @author leojay`fu
 */
import { AppStorageV2, UIUtils } from '@kit.ArkUI';
import { BusinessError } from '@kit.BasicServicesKit';
import { LLog } from '../tools/LLog';
import { WGSettingsPrefs } from '../model/WGSettingsPrefs';
import { NetProbeServer } from './NetProbeServer';

const TAG = 'NetProbeService';

/** 连通性探针状态（AppStorageV2 全局缓存，设置页直读） */
@ObservedV2
export class NetProbeState {
  /** 开关（持久化） */
  @Trace enabled: boolean = false;
  /** 服务正在监听 */
  @Trace running: boolean = false;
  @Trace tcpPort: number = 0;
  @Trace udpPort: number = 0;
  /** 最近一次启动失败的原因（空=无） */
  @Trace error: string = '';
}

/** 全局单例（AppStorageV2连接，UI直读响应式） */
export const netProbeState: NetProbeState =
  AppStorageV2.connect(NetProbeState, () => UIUtils.makeObserved(new NetProbeState()))!;

class NetProbeServiceImpl {
  private server?: NetProbeServer;
  /** 启停串行化：后到的操作等前一个完成后再按最新开关对齐 */
  private queue: Promise<void> = Promise.resolve();

  /** 应用启动时调用：按持久化的开关恢复服务 */
  restore(): void {
    // 偏好初始化是异步的：就绪后再读持久化开关，否则读到的是默认值
    WGSettingsPrefs.whenReady().then((): void => {
      netProbeState.enabled = WGSettingsPrefs.getNetProbeEnabled();
      this.align();
    }).catch((e: BusinessError): void => {
      LLog.error(TAG, { error: e, message: '读取连通性探针开关失败' });
    });
  }

  /** 设置页切换开关：持久化并立即启停 */
  setEnabled(value: boolean): void {
    WGSettingsPrefs.setNetProbeEnabled(value);
    netProbeState.enabled = value;
    netProbeState.error = '';
    this.align();
  }

  /** 应用进程销毁时调用：停服务（不动持久化的开关） */
  stop(): void {
    netProbeState.enabled = false;
    this.align();
  }

  /** 服务与开关对齐（状态已一致时不动服务） */
  private align(): void {
    this.queue = this.queue.then(async (): Promise<void> => {
      if (netProbeState.enabled && this.server == undefined) {
        const server: NetProbeServer = new NetProbeServer();
        try {
          await server.start();
        } catch (e) {
          // 可能只成功了一半（TCP 已监听、UDP 绑定失败）：整体回滚，不留半开的监听
          await server.stop();
          netProbeState.error = describeError(e);
          LLog.error(TAG, `探针服务启动失败: ${netProbeState.error}`);
          return;
        }
        this.server = server;
      } else if (!netProbeState.enabled && this.server != undefined) {
        const server: NetProbeServer | undefined = this.server;
        this.server = undefined;
        await server.stop();
      }
      netProbeState.running = this.server != undefined;
      netProbeState.tcpPort = this.server != undefined ? this.server.boundTcpPort : 0;
      netProbeState.udpPort = this.server != undefined ? this.server.boundUdpPort : 0;
    }).catch((e: Error): void => {
      LLog.error(TAG, { error: e, message: '探针服务启停异常' });
    });
  }
}

/** 全局单例（应用主进程） */
export const netProbeService: NetProbeServiceImpl = new NetProbeServiceImpl();

/** 异常转简短文本：业务错误取 code+message，普通错误取 message，其余原样序列化 */
function describeError(e: Object): string {
  const err = e as BusinessError;
  if (err.code != undefined) {
    return `${err.code} ${err.message}`;
  }
  return e instanceof Error ? e.message : JSON.stringify(e);
}
