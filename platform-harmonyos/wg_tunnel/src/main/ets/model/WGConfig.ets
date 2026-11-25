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
import { LLog } from '../../../../Index';
import { WGDBConf } from './entity/WGConfigEntity';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { buffer } from '@kit.ArkTS';

const TAG = "WGConfig"

// ====================== Status 模块 ======================

/**
 * VPN运行状态 - AppStorageV2内存级持久化
 *
 * VPN进程和主应用进程各自有独立的AppStorageV2存储（进程隔离），
 * 跨进程同步通过 publishVpnChange / syncFromVpnProcess 完成。
 */
@ObservedV2
export class StatusConfig {
  @Trace runningConfigId?: number = undefined;
  @Trace running: boolean = false;
  // ===== 用户开关意图（仅主进程本地维护，不参与跨进程DTO同步） =====
  /** 用户是否开启了开关。true=用户意图开启；只有明确启动异常/VPN进程关闭/用户主动关闭才会置false */
  @Trace isSwitchOpen: boolean = false;
  /** 用户意图开启的配置ID（isSwitchOpen=false时为undefined） */
  @Trace switchConfigId?: number = undefined;
  /**
   * 本进程内用户是否主动关闭过开关（进程存活期内不复位）
   * 用于区分"主进程重启后的冷启动恢复"与"陈旧启动指令晚到"：
   * 真冷启动的进程不可能有本地关闭记录；有过关闭记录后再看到"VPN运行但意图关"，
   * 只能是用户关闭后在途的启动指令完成（如参数直传启动），必须拆除而非恢复意图。
   */
  @Trace hasLocalOff: boolean = false;
  /** 最近一次用户意图开启的时间戳：供保活状态机在切换/启动宽限期内豁免中间态广播 */
  lastSwitchOnTime: number = 0;
  /**
   * 已应用广播的最大发布时刻（单调同步水位线）：订阅层仅应用 ts≥此值的广播状态。
   * 休眠唤醒后CommonEvent积压集中投递，陈旧快照不得倒灌覆盖较新事实。
   */
  lastSyncTs: number = 0;

  isOpen(): boolean {
    return this.runningConfigId != undefined && this.running == true
  }

  /**
   * 当前用户意图开启的配置ID
   * @returns 意图开启的配置ID，未开启时为undefined
   */
  getSwitchOpenId(): number | undefined {
    return this.isSwitchOpen ? this.switchConfigId : undefined;
  }

  /** 转为纯数据DTO，用于跨进程序列化（@Trace属性JSON.stringify会加__ob_前缀） */
  toDTO(): StatusConfigDTO {
    const dto = new StatusConfigDTO()
    dto.runningConfigId = this.runningConfigId
    dto.running = this.running
    return dto
  }
}

/** StatusConfig的纯数据传输对象，无装饰器，序列化安全 */
export class StatusConfigDTO {
  runningConfigId?: number = undefined;
  running: boolean = false;
}

function getStatusConfig(): StatusConfig {
  return AppStorageV2.connect(StatusConfig, () => UIUtils.makeObserved(new StatusConfig()))!;
}

/**
 * Status操作接口
 *
 * - vpnStartRun/vpnStop/vpnStopThrow：仅VPN进程调用
 * - syncFromVpnProcess：主应用进程收到VPN广播后同步
 */
class StatusImpl {
  getConfig(): StatusConfig {
    return getStatusConfig();
  }

  vpnStartRun(configId: number) {
    const config = this.getConfig()
    config.running = true
    config.runningConfigId = configId;
    LLog.info(TAG, `状态更新(running=true): configId=${configId}`)
  }

  vpnStop() {
    const config = this.getConfig()
    config.runningConfigId = undefined;
    config.running = false;
    LLog.info(TAG, `状态更新(running=false)`)
  }

  vpnStopThrow() {
    this.getConfig().running = false;
    LLog.info(TAG, `状态更新(throw, running=false)`)
  }

  syncFromVpnProcess(dto: StatusConfigDTO) {
    const c = this.getConfig()
    c.runningConfigId = dto.runningConfigId
    c.running = dto.running
    // 注意：isSwitchOpen/switchConfigId 是主进程本地的用户意图，
    // 不随VPN进程广播同步，确保VPN启动过程中的中间广播不影响开关状态。
    LLog.info(TAG, `从VPN进程同步: running=${c.running}, configId=${c.runningConfigId}`)
  }

  /**
   * 用户点击开启：立即将本地状态置为开启（意图先行）
   *
   * 点击开关/启动按钮时立即调用，使UI开关即刻显示为开。
   * 注意：running/runningConfigId 为"实际运行事实"，只由VPN进程广播校正
   * （syncFromVpnProcess），此处不伪造，避免启动阶段 isOpen() 提前为真。
   *
   * @param configId 用户意图开启的配置ID
   */
  switchOnIntent(configId: number) {
    const c = this.getConfig()
    c.isSwitchOpen = true
    c.switchConfigId = configId
    c.lastSwitchOnTime = Date.now()
    LLog.info(TAG, `用户意图开启(switchOnIntent): configId=${configId}`)
  }

  /**
   * 用户主动关闭 / 明确启动异常 / VPN进程关闭 → 关闭开关意图
   * switchConfigId 不清空：保留为"最后一次意图的配置id"，供关闭任务执行时校验
   * 目标id是否一致（开关任务无论开关，只有id对上才执行）。读取方均以
   * isSwitchOpen 为门控，保留id不影响任何现有逻辑。
   */
  switchOffIntent() {
    const c = this.getConfig()
    c.isSwitchOpen = false
    c.running = false
    c.runningConfigId = undefined
    c.hasLocalOff = true
    LLog.info(TAG, `用户意图关闭(switchOffIntent)`)
  }

  isRunning(id: number): boolean {
    const config = this.getConfig();
    return config.running && id == config.runningConfigId;
  }
}

// ====================== RunArg 模块 ======================

/**
 * VPN待运行配置参数 - AppStorageV2内存级持久化
 *
 * runWGConfig启动时先缓存到此处：
 * - VEA运行中 → 直接发SWITCH指令
 * - VEA未运行 → 启动VEA，VEA轮询CONFIG_QUERY，EntryAbility从此缓存读取回复START
 *
 * 使用AppStorageV2而非静态变量：应用运行期间不被系统回收，退出即丢失。
 */
@ObservedV2
export class RunArgConfig {
  @Trace pendingConfigId?: number = undefined;
  @Trace pendingDbConf?: WGDBConf = undefined;
  @Trace runningConfMd5?: string = undefined;
  /** 待启动是否为用户手动开启：VEA 轮询 CONFIG_QUERY 时随 START 指令下发（API 21 降级路径） */
  @Trace pendingFreshPort: boolean = false;
}

function getRunArgConfig(): RunArgConfig {
  return AppStorageV2.connect(RunArgConfig, () => UIUtils.makeObserved(new RunArgConfig()))!;
}

/**
 * RunArg操作接口
 */
class RunArgImpl {
  getConfig(): RunArgConfig {
    return getRunArgConfig();
  }

  /**
   * @param freshPort 是否用户手动开启（缺省 false = 系统自动恢复，沿用已记录端口）
   */
  set(configId: number, wgDbConf: WGDBConf, freshPort: boolean = false): void {
    const c = this.getConfig();
    c.pendingConfigId = configId;
    c.pendingDbConf = wgDbConf;
    c.pendingFreshPort = freshPort;
  }

  clear(): void {
    const c = this.getConfig();
    c.pendingConfigId = undefined;
    c.pendingDbConf = undefined;
    c.runningConfMd5 = undefined;
    c.pendingFreshPort = false;
  }

  hasConfig(): boolean {
    const c = this.getConfig();
    return c.pendingConfigId != undefined && c.pendingDbConf != undefined;
  }

  getConfigId(): number | undefined {
    return this.getConfig().pendingConfigId;
  }

  getDbConf(): WGDBConf | undefined {
    return this.getConfig().pendingDbConf;
  }

  setRunningMd5(md5: string): void {
    this.getConfig().runningConfMd5 = md5;
  }

  getRunningMd5(): string | undefined {
    return this.getConfig().runningConfMd5;
  }

  /** 待启动是否为用户手动开启（VEA 重新取首次连接端口） */
  getPendingFreshPort(): boolean {
    return this.getConfig().pendingFreshPort;
  }
}

// ====================== WGConfig 聚合 ======================

/**
 * WGConfig - 聚合Status和RunArg两个模块
 *
 * status：VPN运行状态（running/runningConfigId）
 * runArg：待运行配置缓存（pendingConfigId/pendingDbConf）
 */
class WGConfigImpl {
  readonly status = new StatusImpl();
  readonly runArg = new RunArgImpl();
}

const WGConfig = new WGConfigImpl();

export default WGConfig;

/**
 * @throws
 */
export function computeConfMd5(conf: WGDBConf): string {
  const json = JSON.stringify(conf);
  const md = cryptoFramework.createMd('MD5');
  md.updateSync({ data: new Uint8Array(buffer.from(json, 'utf-8').buffer) });
  const result = md.digestSync();
  return Array.from(result.data).map(b => b.toString(16).padStart(2, '0')).join('');
}
