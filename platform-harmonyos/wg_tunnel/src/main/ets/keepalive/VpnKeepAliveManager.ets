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
import { bundleManager, common } from '@kit.AbilityKit';
import { backgroundTaskManager } from '@kit.BackgroundTasksKit';
import { BusinessError } from '@kit.BasicServicesKit';
import { notificationManager } from '@kit.NotificationKit';
import { connection, vpnExtension } from '@kit.NetworkKit';
import { AppStorageV2, UIUtils } from '@kit.ArkUI';
import { LLog } from '../tools/LLog';
import { WireGuard } from '../model/WGHelper';
import { VpnConfigAction } from '../model/entity/VpnConfigAction';
import VPNEventStatusParams, { VpnEventTag } from '../model/entity/VPNEventStatusParams';
import { MessageType, StreamDirection, StreamLogMessage } from '../model/entity/napi_entity';
import { SubEventCancel } from '../model/WGEvent';
import { longTaskModel, ContinuousTaskState } from './LongTaskModel';
import { SingleFlightLoop } from './SingleFlightLoop';
import { WgStrings } from '../tools/WgStrings';

const TAG = 'VpnKeepAliveMgr';

// ==================== 调参定义（按模块分组，构造可注入覆盖） ====================

/** 检查循环参数 */
export interface LoopParams {
  /** 空闲最长等待：超过触发周期检查轮 */
  maxWaitMs: number;

  /** 最小轮间隔：两轮之间的硬性下限 */
  minGapMs: number;
}

/** 控制面新鲜度模块参数 */
export interface FreshnessParams {
  /** 通知新鲜度阈值：超过视为控制面失联 */
  staleMs: number;

  /** 状态查询回复的临时监听超时 */
  replyTimeoutMs: number;

  /** 存活确认后的探测抑制窗口 */
  probeSuppressMs: number;
}

/** 隧道数据面模块参数 */
export interface TunnelParams {
  /** 入站失联阈值（外发武装下判死） */
  inboundStaleMs: number;

  /** 外发武装窗口 */
  outboundWindowMs: number;

  /** 热重连最小间隔 */
  reconnectMinIntervalMs: number;

  /** 强重启兜底阈值（热重连无效后） */
  forceRestartStaleMs: number;
}

/** 长时任务重建模块参数 */
export interface ReapplyParams {
  /** 指数退避基础间隔 */
  baseIntervalMs: number;

  /** 指数退避上限 */
  maxIntervalMs: number;
}

/** 修复策略模块参数 */
export interface RepairParams {
  /** 连续修复失败上限（超过回滚开关并提示） */
  failLimit: number;
}

/** 保活检查调参集合（按模块分组） */
export interface KeepAliveParams {
  /** 检查循环节拍 */
  loop: LoopParams;

  /** 控制面新鲜度 */
  freshness: FreshnessParams;

  /** 隧道数据面 */
  tunnel: TunnelParams;

  /** 长时任务重建 */
  reapply: ReapplyParams;

  /** 修复策略 */
  repair: RepairParams;

  /** 开关宽限窗：刚开启后VEA中间态关闭广播不视为进程死亡 */
  switchGraceMs: number;
}

/** 默认调参 */
export const DEFAULT_KEEP_ALIVE_PARAMS: KeepAliveParams = {
  loop: { maxWaitMs: 60 * 1000, minGapMs: 3 * 1000 },
  freshness: {
    staleMs: 90 * 1000,
    // 回复超时须容忍VEA主线程被DNS解析阻塞的时长（网络切换期系统DNS走已死隧道，
    // getAddressesByName可阻塞5-10s+，5s超时会把"忙"误判成"冻结"进而误杀健康VEA）
    replyTimeoutMs: 15 * 1000,
    probeSuppressMs: 5 * 60 * 1000,
  },
  tunnel: {
    inboundStaleMs: 180 * 1000,
    outboundWindowMs: 120 * 1000,
    reconnectMinIntervalMs: 2 * 60 * 1000,
    forceRestartStaleMs: 10 * 60 * 1000,
  },
  reapply: { baseIntervalMs: 30 * 1000, maxIntervalMs: 10 * 60 * 1000 },
  repair: { failLimit: 3 },
  switchGraceMs: 8 * 1000,
};

// ==================== 模块对象（各模块的参数+运行状态，按模块分组） ====================

/** 控制面新鲜度模块：VEA通知监听与失联判定 */
class FreshnessModule {
  readonly staleMs: number;
  readonly replyTimeoutMs: number;
  readonly probeSuppressMs: number;
  /** 最后一次收到VEA通知的时间戳（流日志+状态广播任一即刷新） */
  lastNotifyTime: number = 0;
  /** 上次状态回复确认存活的时间戳（探测抑制基准） */
  lastAliveConfirmTime: number = 0;
  /** 状态查询的pending回复resolver（临时监听，由subscribeVpnChange消费） */
  replyResolver?: (params: VPNEventStatusParams) => void;

  constructor(p: FreshnessParams) {
    this.staleMs = p.staleMs;
    this.replyTimeoutMs = p.replyTimeoutMs;
    this.probeSuppressMs = p.probeSuppressMs;
  }
}

/** 隧道数据面模块：入站/外发观测与两级恢复节奏 */
class TunnelModule {
  readonly inboundStaleMs: number;
  readonly outboundWindowMs: number;
  readonly reconnectMinIntervalMs: number;
  readonly forceRestartStaleMs: number;
  /** 最后收到流日志的时间戳（用于判断隧道是否有任何活动） */
  lastStreamLogTime: number = 0;
  /** 最后一次成功入站（RECEIVE且success）的时间戳：隧道活性的唯一可信依据 */
  lastInboundTime: number = 0;
  /** 最后一次外发活动（SEND流日志或SOCKET_ERROR事件）的时间戳：判死的武装信号 */
  lastOutboundTime: number = 0;
  /** 上次热重连请求时间戳 */
  lastReconnectRequestTime: number = 0;
  /** 上次强重启VEA时间戳 */
  lastForceRestartTime: number = 0;

  constructor(p: TunnelParams) {
    this.inboundStaleMs = p.inboundStaleMs;
    this.outboundWindowMs = p.outboundWindowMs;
    this.reconnectMinIntervalMs = p.reconnectMinIntervalMs;
    this.forceRestartStaleMs = p.forceRestartStaleMs;
  }
}

/** 长时任务重建模块：指数退避节奏与失败计数 */
class ReapplyModule {
  readonly baseIntervalMs: number;
  readonly maxIntervalMs: number;
  /** 上次重新申请保活的时间戳 */
  lastTime: number = 0;
  /** 重新申请保活连续失败次数（成功归零），用于指数退避 */
  failures: number = 0;

  constructor(p: ReapplyParams) {
    this.baseIntervalMs = p.baseIntervalMs;
    this.maxIntervalMs = p.maxIntervalMs;
  }
}

/** 修复策略模块：连续失败计数 */
class RepairModule {
  readonly failLimit: number;
  /** 连续修复失败计数（收到运行确认清零） */
  consecutiveFails: number = 0;

  constructor(p: RepairParams) {
    this.failLimit = p.failLimit;
  }
}

/** VPN控制面/数据面观察结果（observeVpn，只读观测，修复由checkRound串行执行） */
interface ObservedVpn {
  needRestartProcess: boolean; // 进程死/冻结 → 重启进程
  needRestartService: boolean; // 进程活、服务挂起 → 重启服务
}

/** 长时任务观察结果（observeLongTask） */
interface ObservedLongTask {
  needRecreate: boolean; // 被系统关闭/挂起 → 重建
}

/** 网络/VPN残留诊断结果 */
interface NetworkDiagnosis {
  residue: boolean;       // true=VPN网络残留未清理（意图已关但VPN网络仍挂载）
  vpnMounted: boolean;    // true=系统存在BEARER_VPN网络（挂载中）
  hasNetwork: boolean;    // false=无默认网络（可能正是残留坏状态）
  netType: string;        // 当前网络类型（WiFi/移动数据/以太网）
  detail: string;         // 简明状态摘要
}

// ==================== 网络残留全局状态（AppStorageV2，设置页/诊断UI共享） ====================

/**
 * 网络残留诊断的全局状态（AppStorageV2全局缓存）
 *
 * 由 refreshNetworkDiagnosis 写入（网络开启/关闭/变化事件与设置页触发），
 * 设置页「修复网络」小字实时展示。
 */
@ObservedV2
export class NetworkResidueState {
  /** 诊断进行中 */
  @Trace checking: boolean = false;
  /** 检测到VPN网络残留（默认网络仍挂VPN bearer 或 无默认网络） */
  @Trace residue: boolean = false;
  /** VPN网络挂载状态（系统存在BEARER_VPN网络） */
  @Trace vpnMounted: boolean = false;
  /** 设备当前是否有可用网络 */
  @Trace hasNetwork: boolean = true;
  /** 当前网络类型（WiFi/移动数据/以太网） */
  @Trace netType: string = '';
  /** 简明状态摘要 */
  @Trace detail: string = '';
  /** 最近诊断时间戳（0=未诊断） */
  @Trace checkedAt: number = 0;
}

/** 全局单例（AppStorageV2连接，UI直读响应式） */
export const networkResidueState: NetworkResidueState =
  AppStorageV2.connect(NetworkResidueState, () => UIUtils.makeObserved(new NetworkResidueState()))!;

// ==================== 主页VPN运行状态条全局状态（AppStorageV2，主页固定单行窗体） ====================

/**
 * 运行状态条的会话阶段（按真实事件顺序推进，UI据此显示逐级状态文案）
 *
 * 开启链路：点击开启(STARTING) → VEA确认运行(START_VPN广播→SERVICE_UP)
 *   → 发出握手发起包(流日志SEND→HANDSHAKING) → 收到握手响应/成功入站数据(CONNECTED)。
 * 关闭链路：点击关闭(STOPPING) → 服务拆除完成(会话结束广播→STOPPED，短暂展示后回IDLE)。
 * 异常链路：启动失败/进程死亡/运行异常 → 直接回IDLE（状态条隐藏，失败原因走Toast）。
 */
export enum VpnRunPhase {
  /** 空闲：状态条隐藏 */
  IDLE = 'idle',
  /** 启动VPN中：用户已点击开启，VEA尚未确认运行 */
  STARTING = 'starting',
  /** 服务已启动等待握手：VEA已确认运行，尚未见到握手发起迹象 */
  SERVICE_UP = 'serviceUp',
  /** 发起握手：已发出握手发起包（成功出站），等待响应 */
  HANDSHAKING = 'handshaking',
  /** 握手成功：已收到握手响应（或成功入站数据隐含确认），连接可用 */
  CONNECTED = 'connected',
  /** 关闭中：用户已点击关闭，服务拆除尚未完成 */
  STOPPING = 'stopping',
  /** 关闭成功：拆除完成（短暂展示"关闭成功"后回IDLE） */
  STOPPED = 'stopped',
}

/**
 * 状态条文案包（多语言）：buildStatusText/formatGapBefore 经此参数取文案，
 * 默认为中文常量包（LocalUnit 单测不依赖 resourceManager）；
 * UI 层用 vpnStatusTextsFromResources() 按当前应用语言构造。
 * 含变量文案用 %1$s/%2$s 占位（本类 fill 按序填充）。
 */
export interface VpnStatusTexts {
  starting: string;
  stopping: string;
  stopped: string;
  socketErrorFmt: string;
  handshakeOk: string;
  connectedFmt: string;
  handshakeSent: string;
  serviceStarted: string;
  gapNone: string;
  gapNow: string;
  gapSecFmt: string;
  gapMinFmt: string;
  gapHourFmt: string;
}

/** 中文默认文案包（回落与单测基准；断言锁定值见 VpnRunStatusText.test.ets） */
export const DEFAULT_VPN_STATUS_TEXTS: VpnStatusTexts = {
  starting: '启动VPN中…',
  stopping: '关闭中…',
  stopped: '关闭成功',
  socketErrorFmt: 'Socket异常：%1$s',
  handshakeOk: '握手成功，已连接',
  connectedFmt: '已连接 · 收%1$s 发%2$s',
  handshakeSent: '已发起握手，等待响应…',
  serviceStarted: '服务已启动，等待握手…',
  gapNone: '无',
  gapNow: '刚刚',
  gapSecFmt: '%1$s秒前',
  gapMinFmt: '%1$s分钟前',
  gapHourFmt: '%1$s小时前',
};

/** 按当前应用语言构造状态条文案包（资源键 status_*，定义在 wg_tunnel 资源） */
export function vpnStatusTextsFromResources(): VpnStatusTexts {
  return {
    starting: WgStrings.s('status_starting'),
    stopping: WgStrings.s('status_stopping'),
    stopped: WgStrings.s('status_stopped'),
    socketErrorFmt: WgStrings.s('status_socket_error_fmt'),
    handshakeOk: WgStrings.s('status_handshake_ok'),
    connectedFmt: WgStrings.s('status_connected_fmt'),
    handshakeSent: WgStrings.s('status_handshake_sent'),
    serviceStarted: WgStrings.s('status_service_started'),
    gapNone: WgStrings.s('status_gap_none'),
    gapNow: WgStrings.s('status_gap_now'),
    gapSecFmt: WgStrings.s('status_gap_sec'),
    gapMinFmt: WgStrings.s('status_gap_min'),
    gapHourFmt: WgStrings.s('status_gap_hour'),
  };
}

/**
 * VPN运行状态条数据（AppStorageV2连接，UI直读响应式）
 *
 * 数据源（两条既有订阅写入，不新开订阅）：
 * - subscribeVpnStreamLogs：成功入站=心跳时刻/握手响应成功=连接确认/
 *   SOCKET_ERROR=链路异常（socket连接不成功的提示来源）；
 * - subscribeVpnChange：START_VPN=新会话开启（重置握手/心跳，等待连接确认），
 *   进程关闭/服务停止/异常=会话结束。
 * - 用户点击开/关的意图时刻由开关事务（VpnToggleService）经 markStarting/markStopping 写入，
 *   使状态条在广播到达前就能反映"启动VPN中/关闭中"。
 * 时刻字段供UI换算"收/发X前"；文案由 buildStatusText 生成（可单测）。
 */
@ObservedV2
export class VpnRunStatusState {
  /** VPN服务运行中（START_VPN起，进程关闭/服务停止/异常止） */
  @Trace running: boolean = false;
  /** 运行中的配置id（-1=无） */
  @Trace runningConfigId: number = -1;
  /** 已收到成功握手响应=连接成功（新会话开启时重置为false，等待确认） */
  @Trace handshakeOk: boolean = false;
  /** 最近一次成功入站（握手/数据）时刻=心跳（0=尚无入站） */
  @Trace lastHeartbeatTime: number = 0;
  /** 最近一次成功出站时刻（0=尚无出站） */
  @Trace lastOutboundTime: number = 0;
  /** 最近SOCKET_ERROR描述（''=无异常） */
  @Trace socketError: string = '';
  /** 最近SOCKET_ERROR时刻 */
  @Trace socketErrorTime: number = 0;
  /** 会话阶段（开启/关闭全链路逐级推进，见 VpnRunPhase） */
  @Trace phase: VpnRunPhase = VpnRunPhase.IDLE;
  /** 进入当前phase的时刻ms（STOPPED保鲜/STARTING超时兜底/CONNECTED"握手成功"过渡均以此计时；0=无时刻语义） */
  @Trace phaseAt: number = 0;

  /** 进入STARTING（用户点击开启）：重置上一会话痕迹，等待VEA运行确认 */
  markStarting(): void {
    this.running = false;
    this.runningConfigId = -1;
    this.handshakeOk = false;
    this.lastHeartbeatTime = 0;
    this.lastOutboundTime = 0;
    this.socketError = '';
    this.phase = VpnRunPhase.STARTING;
    this.phaseAt = Date.now();
  }

  /** 进入STOPPING（用户点击关闭）：保留running使状态条持续展示"关闭中"直到拆除完成 */
  markStopping(): void {
    this.phase = VpnRunPhase.STOPPING;
    this.phaseAt = Date.now();
  }

  /** 进入STOPPED（拆除完成）：清会话事实，"关闭成功"短暂展示后由 isBannerVisible 归隐 */
  markStopped(): void {
    this.running = false;
    this.runningConfigId = -1;
    this.handshakeOk = false;
    this.socketError = '';
    this.phase = VpnRunPhase.STOPPED;
    this.phaseAt = Date.now();
  }

  /** 回到IDLE（异常结束/启动失败/进程死亡）：状态条立即隐藏 */
  markIdle(): void {
    this.running = false;
    this.runningConfigId = -1;
    this.handshakeOk = false;
    this.socketError = '';
    this.phase = VpnRunPhase.IDLE;
    this.phaseAt = 0;
  }

  /**
   * 会话结束广播（进程关闭/服务停止/运行异常/启动失败）到达时的阶段收敛（纯逻辑，可单测）
   *
   * - STOPPING：用户主动关闭且拆除完成 → "关闭成功"（markStopped）；
   * - STOPPED：保持不动——主进程关闭VEA进程后，onDestroy 还会广播一条
   *   STOP_VPN(vpnThreadRunning=false)，比 VPN_SERVICE_STOPPED 晚到几百毫秒；
   *   若不守卫会把"关闭成功"秒藏回IDLE（迟到广播不覆盖，让其自然满保鲜期消失）；
   * - 强重启中间态：保持运行展示（SERVICE_UP），等待随后的 START_VPN 重建，避免状态条闪烁；
   * - 其余（异常结束/启动失败）：状态条直接隐藏（失败原因走Toast/开关回滚）。
   *
   * @param isForceRestarting 保活管理器是否正处于强重启VEA的中间态
   */
  onSessionEnd(isForceRestarting: boolean): void {
    if (this.phase === VpnRunPhase.STOPPING) {
      this.markStopped();
    } else if (this.phase === VpnRunPhase.STOPPED) {
      // 关闭成功已展示：迟到/重复的会话结束广播不覆盖、不刷新计时，自然到期消失
    } else if (isForceRestarting) {
      this.phase = VpnRunPhase.SERVICE_UP;
      this.phaseAt = Date.now();
    } else {
      this.markIdle();
    }
  }

  /**
   * 状态条是否可见（纯逻辑，可单测）
   *
   * - 意图/运行阶段恒可见；STOPPED"关闭成功"仅短暂展示（默认3s）；
   * - STOPPING/STARTING 设超时兜底：拆除挂死（如DNS残留）或启动确认丢失时，
   *   状态条不永久滞留——真实结局由保活状态机收敛（回滚意图/重试），状态条只负责不误导。
   *
   * @param now 当前时刻ms（UI定时刷新驱动）
   * @param stoppedFreshMs STOPPED"关闭成功"展示时长
   * @param stoppingTimeoutMs STOPPING超时兜底
   * @param startingTimeoutMs STARTING超时兜底
   */
  isBannerVisible(now: number, stoppedFreshMs: number = 3 * 1000,
    stoppingTimeoutMs: number = 30 * 1000, startingTimeoutMs: number = 60 * 1000): boolean {
    switch (this.phase) {
      case VpnRunPhase.IDLE:
        return false;
      case VpnRunPhase.STOPPED:
        return (now - this.phaseAt) < stoppedFreshMs;
      case VpnRunPhase.STOPPING:
        return (now - this.phaseAt) < stoppingTimeoutMs;
      case VpnRunPhase.STARTING:
        return (now - this.phaseAt) < startingTimeoutMs;
      default:
        return true;
    }
  }

  /**
   * 生成状态条单行文案（纯逻辑，可单测）
   *
   * 阶段优先：STARTING/STOPPING/STOPPED是用户意图时刻，即使上一会话留有
   * Socket异常/收发时间也不回显，保证"启动VPN中→…→关闭中→关闭成功"链路连贯；
   * 运行阶段内Socket异常提示优先（保鲜窗口内且其后无成功流日志）。
   *
   * 文案经 texts 参数注入（默认中文常量包，单测不依赖 resourceManager）；
   * UI 层传 vpnStatusTextsFromResources() 按当前应用语言取值。
   *
   * @param now 当前时刻ms（UI定时刷新驱动"Xs前"滚动）
   * @param socketErrorFreshMs socket异常提示的保鲜窗口（超过且已有后续成功流日志则不再提示）
   * @param connectedFreshMs CONNECTED进入后的"握手成功"过渡文案时长，之后回落收发稳态文案
   * @param texts 状态条文案包（多语言）
   */
  buildStatusText(now: number, socketErrorFreshMs: number = 30 * 1000,
    connectedFreshMs: number = 3 * 1000,
    texts: VpnStatusTexts = DEFAULT_VPN_STATUS_TEXTS): string {
    switch (this.phase) {
      case VpnRunPhase.STARTING:
        return texts.starting;
      case VpnRunPhase.STOPPING:
        return texts.stopping;
      case VpnRunPhase.STOPPED:
        return texts.stopped;
      default:
        break;
    }
    if (!this.running) {
      return '';
    }
    // Socket异常优先：保鲜窗口内且其后无成功流日志（出站/入站成功即视为已恢复）
    const hasSuccessAfterError =
      this.lastOutboundTime > this.socketErrorTime || this.lastHeartbeatTime > this.socketErrorTime;
    if (this.socketError !== '' && (now - this.socketErrorTime) < socketErrorFreshMs && !hasSuccessAfterError) {
      return this.fill(texts.socketErrorFmt, this.socketError);
    }
    if (this.handshakeOk) {
      // 刚确认连接的短暂过渡（显式握手响应进入时phaseAt=时刻；数据隐含确认phaseAt=0不展示过渡）
      if (this.phase === VpnRunPhase.CONNECTED && this.phaseAt > 0 && (now - this.phaseAt) < connectedFreshMs) {
        return texts.handshakeOk;
      }
      // 已连接：分列收/发两个方向——keepalive只保证发方向周期活跃，
      // 收方向增长停滞=对端无回包/无下行业务，二者分开呈现才可判别
      return this.fill(texts.connectedFmt,
        this.formatGapBefore(now, this.lastHeartbeatTime, texts),
        this.formatGapBefore(now, this.lastOutboundTime, texts));
    }
    // 服务已运行但握手未确认：区分"服务刚起"与"已发出握手发起包等待响应"
    return this.lastOutboundTime > 0 ? texts.handshakeSent : texts.serviceStarted;
  }

  /** 模板占位填充（%1$s/%2$s 按序替换；纯字符串操作，LocalUnit 可测） */
  private fill(template: string, ...args: string[]): string {
    let out = template;
    args.forEach((v: string, i: number): void => {
      out = out.replace(`%${i + 1}$s`, v);
    });
    return out;
  }

  /**
   * 时刻转"X前"可读间隔（纯逻辑，可单测；0/负值=尚无该方向数据）
   *
   * @param now 当前时刻ms
   * @param ts 目标时刻ms
   * @param texts 状态条文案包（多语言）
   */
  formatGapBefore(now: number, ts: number, texts: VpnStatusTexts = DEFAULT_VPN_STATUS_TEXTS): string {
    if (ts <= 0) {
      return texts.gapNone;
    }
    if (ts >= now) {
      // 时刻领先当前基准不算"无"：UI的nowTick每秒才刷新，刚写入的时刻会
      // 领先它最多1秒，此时应显示刚刚
      return texts.gapNow;
    }
    const sec = Math.floor((now - ts) / 1000);
    if (sec < 60) {
      return sec <= 0 ? texts.gapNow : texts.gapSecFmt.replace('%1$s', `${sec}`);
    }
    if (sec < 3600) {
      return texts.gapMinFmt.replace('%1$s', `${Math.floor(sec / 60)}`);
    }
    return texts.gapHourFmt.replace('%1$s', `${Math.floor(sec / 3600)}`);
  }
}

/** 全局单例（AppStorageV2连接，UI直读响应式） */
export const vpnRunStatusState: VpnRunStatusState =
  AppStorageV2.connect(VpnRunStatusState, () => UIUtils.makeObserved(new VpnRunStatusState()))!;

/**
 * 判定一条广播能否作为状态查询的消歧回复（纯逻辑，可单测）
 *
 * 仅接受查询类tag（QUERY_STATUS=VEA真实回复 / QUERY_NO_RUNNING=本地自答），
 * 且发布时刻距now不超过新鲜窗口——休眠期间CommonEvent积压的陈旧广播
 * （如startVpn携带vpnThreadRunning=true）在唤醒后集中投递，
 * 曾抢先充当回复伪造"VEA存活"证据，导致漏修复，一律拒绝。
 *
 * @param params 待判定广播
 * @param now 当前时刻ms
 * @param freshMs 新鲜窗口（与探测超时同源：replyTimeoutMs）
 */
export function isFreshQueryReply(params: VPNEventStatusParams, now: number, freshMs: number): boolean {
  const tag = params.tag as VpnEventTag;
  if (tag !== VpnEventTag.QUERY_STATUS && tag !== VpnEventTag.QUERY_NO_RUNNING) {
    return false;
  }
  const ts = params.ts ?? 0;
  return ts > 0 && (now - ts) <= freshMs;
}

/**
 * VPN保活管理器 - 可复用的后台保活门面（wg_tunnel模块）
 *
 * 【职责】
 * 将"VPN后台保活机制"从具体UIAbility（EntryAbility）中剥离并封装为可复用组件：
 * 1. 绑定 UIAbilityContext（backgroundTaskManager要求UIAbilityContext）
 * 2. 订阅VPN跨进程事件（状态变化、流日志），驱动保活状态机：
 *    - VPN运行(vpnThreadRunning=true) → 启动长时任务 + 通知 + 后台隧道健康守护
 *    - VPN停止(vpnThreadRunning=false) → 停止长时任务，并确认VPN网络清理
 * 3. 后台隧道健康守护：长时任务保活主进程期间持续检测隧道活性，
 *    无需打开App即可自动重连（热重连 → 强重启VEA兜底）
 * 4. 提供 onAppForeground/onAppBackground 钩子供UIAbility生命周期调用
 *
 * 【可复用性】
 * 通过 attach(context)/detach() 与任意UIAbility绑定：
 * - EntryAbility.onCreate → attach
 * - EntryAbility.onDestroy → detach
 * - EntryAbility.onForeground → onAppForeground
 * - EntryAbility.onBackground → onAppBackground
 *
 * 【设计要点】
 * - 主进程被DATA_TRANSFER长时任务保活，锁屏/息屏期间定时器持续运行
 * - VEA进程可能被系统冻结，其内部定时器停摆，无法自检 → 主进程是唯一可靠检测点
 * - 所有保活触发源经SingleFlightLoop检查循环汇聚：单飞行串行执行检查轮，
 *   空闲60s周期兜底，执行期信号合并/丢弃——杜绝await空窗并发注册多个长时任务
 *
 * Created on 2026/9/7.
 * @author leojay`fu
 */
export class VpnKeepAliveManager {
  // 绑定的UIAbilityContext（backgroundTaskManager/notificationManager需要）
  private context?: common.UIAbilityContext;
  // VPN状态变化监听句柄
  private vpnChangeCancel?: SubEventCancel;
  // VPN流日志监听句柄
  private vpnStreamLogCancel?: SubEventCancel;
  // ===== 长时任务系统事件回调引用（用于on/off成对注销） =====
  private onTaskCancelCb: (info: backgroundTaskManager.ContinuousTaskCancelInfo) => void =
    (info: backgroundTaskManager.ContinuousTaskCancelInfo): void => {
      LLog.warn(TAG, `长时任务被系统取消: taskId=${info.id}, reason=${info.reason}`);
      // 系统已回收长时任务，若VPN仍开启则重新申请保活
      this.checkLoop.signal('sysCancel');
    };
  private onTaskSuspendCb: (info: backgroundTaskManager.ContinuousTaskSuspendInfo) => void =
    (info: backgroundTaskManager.ContinuousTaskSuspendInfo): void => {
      LLog.warn(TAG, `长时任务被系统挂起: taskId=${info.continuousTaskId}, suspendState=${info.suspendState}, ` +
        `reason=${info.suspendReason}`);
      // 挂起期间进程冻结、VPN实际失去保活，若VPN仍开启则重新申请恢复激活
      this.checkLoop.signal('sysCancel');
    };
  private onTaskActiveCb: (info: backgroundTaskManager.ContinuousTaskActiveInfo) => void =
    (info: backgroundTaskManager.ContinuousTaskActiveInfo): void => {
      LLog.info(TAG, `长时任务已激活: taskId=${info.id}`);
      this.checkLoop.start();
    };
  // ==================== 模块化调参与状态（按模块分组） ====================
  /** 注入的原始调参（loop重建与switchGraceMs等根级参数来源） */
  private readonly params: KeepAliveParams;
  /** 控制面新鲜度模块（参数+状态） */
  private readonly freshness: FreshnessModule;
  /** 隧道数据面模块（参数+状态） */
  private readonly tunnel: TunnelModule;
  /** 长时任务重建模块（参数+状态） */
  private readonly reapply: ReapplyModule;
  /** 修复策略模块（参数+状态） */
  private readonly repair: RepairModule;
  // ===== 保活检查循环：等待(信号|空闲60s)→checkRound 单飞行调度 =====
  // 为什么由主进程循环驱动检测：主进程被DATA_TRANSFER长时任务保活，
  // 锁屏/息屏期间主进程定时器持续运行；VEA进程可能被系统冻结，其内部
  // 定时器停摆无法自检，主进程是唯一可靠检测点。
  private readonly checkLoop: SingleFlightLoop;

  constructor(params: KeepAliveParams = DEFAULT_KEEP_ALIVE_PARAMS) {
    this.params = params;
    this.freshness = new FreshnessModule(params.freshness);
    this.tunnel = new TunnelModule(params.tunnel);
    this.reapply = new ReapplyModule(params.reapply);
    this.repair = new RepairModule(params.repair);
    // 注入自定义调参：重建循环以应用自定义节拍
    this.checkLoop = new SingleFlightLoop(
      (source: string): Promise<void> => this.checkRound(source),
      params.loop.maxWaitMs,
      params.loop.minGapMs
    );
  }

  // ==================== 其他状态 ====================
  /** 强重启VEA进行中标志：期间VEA会短暂广播STOP_VPN，需保护开关意图与保活不被误停 */
  private isForceRestarting: boolean = false;
  /** 最近一次收到START_VPN（建链成功）时刻：冻结误杀防护——新生命30s内不击杀 */
  private lastStartVpnAt: number = 0;
  /** 网络开启/关闭/变化监听（刷新网络残留诊断全局状态） */
  private netStateConnection?: connection.NetConnection;

  /**
   * 是否已绑定UIAbilityContext
   */
  isAttached(): boolean {
    return this.context != undefined;
  }

  /**
   * 【用户点击开启开关】直接启动保活（长时任务 + 通知 + 后台隧道健康守护）
   *
   * 由UI在点击开启时调用（需先经 WireGuard.config.status.switchOnIntent 置用户意图）。
   * 长时任务启动不再由VPN服务状态事件(START_VPN等)控制，而是跟随用户开关：
   * - 用户开启 → 立即启动保活，无需等待VPN进程/连接建立
   * - 用户关闭/异常 → onSwitchOff 停止保活
   */
  onSwitchOn(): void {
    if (this.context == undefined) {
      LLog.warn(TAG, 'onSwitchOn失败：context未绑定');
      return;
    }
    if (!WireGuard.config.status.getConfig().isSwitchOpen) {
      // 意图已被关闭（如快速开关交错、异步启动晚完成）：不启动保活，防止僵尸长时任务
      LLog.info(TAG, 'onSwitchOn时开关意图已关闭，跳过启动保活');
      return;
    }
    LLog.info(TAG, '用户开启开关，启动保活检查');
    // 检查循环：信号唤醒执行一轮检查+激活（单飞行，执行中重复触发自动丢弃）
    this.checkLoop.signal('switchOn');
    // 重置通知新鲜度基准与修复计数：启动确认不再是独立看门狗，
    // "启动后长时间收不到VEA通知"由检查轮的统一失联判定兜底
    this.freshness.lastNotifyTime = Date.now();
    this.repair.consecutiveFails = 0;
  }

  /**
   * 【用户点击关闭开关】停止保活（长时任务 + 通知 + 后台隧道健康守护）
   *
   * 由UI在点击关闭时调用（需先经 WireGuard.config.status.switchOffIntent）。
   */
  onSwitchOff(): void {
    LLog.info(TAG, '用户关闭开关，停止长时任务');
    this.stopLongTaskIfNeeded();
  }

  /**
   * 意图开启时确保长时任务与守护在运行（幂等兜底）
   *
   * 供VPN事件回调使用：意图开启场景下，若保活因故未运行（如冷启动恢复、
   * 或 onSwitchOn 因系统暂未受理而失败）则补启；已运行则仅更新通知。
   *
   * @param connectedIps 事件携带的连接IP（可选，用于更新通知）
   */
  private ensureKeepAliveWhenIntendedOn(connectedIps?: Record<number, string>): void {
    if (!WireGuard.config.status.getConfig().isSwitchOpen) {
      return;
    }
    if (connectedIps != undefined) {
      // 连接IP先落通知数据缓存（发布由通知循环节流择机，内容取最新）
      longTaskModel.updateVpnData({ connectedIps: connectedIps });
    }
    this.checkLoop.signal('broadcast');
  }

  // ===================== 保活检查与激活 =====================

  /**
   * 一轮保活检查（检查循环的执行体，单飞行串行内执行）
   *
   * 所有触发源（switchOn / 系统取消挂起回调 / 空闲周期 / 退后台 / 广播 / 回前台）
   * 经 checkLoop.signal 汇聚于此。结构：意图门 → Promise.all 并行双任务——
   * "VPN检查+结果处理"与"长时任务检查+结果处理"各自在任务内闭环完成。
   *
   * @param source 触发来源（日志定位；'idle'=空闲周期轮，其余为事件/用户源）
   */
  private async checkRound(source: string): Promise<void> {
    const ctx = this.context;
    if (ctx == undefined) {
      return;
    }
    if (!WireGuard.config.status.getConfig().isSwitchOpen) {
      return;
    }
    await Promise.all([
      this.checkAndRepairVpn().catch((e: Error): void => {
        LLog.error(TAG, `VPN检查/修复任务异常: ${e.message}`);
      }),
      this.checkAndRepairLongTask(source, ctx).catch((e: Error): void => {
        LLog.error(TAG, `长时任务检查/修复任务异常: ${e.message}`);
      }),
    ]);
  }

  /** VPN任务闭环：观察控制面 → 修复（重启进程/重启服务） → 数据面隧道恢复 */
  private async checkAndRepairVpn(): Promise<void> {
    const vpn: ObservedVpn = await this.observeVpn();
    if (vpn.needRestartProcess) {
      await this.repairVpnProcess();
      return;
    }
    if (vpn.needRestartService) {
      await this.repairVpnService();
      return;
    }
    // 数据面隧道失效（有通知但入站死+外发武装）：既有热重连→强重启两级恢复
    this.checkVpnTunnelHealth();
  }

  /** 长时任务闭环：观察系统状态 → 被系统关闭/挂起则重建（空闲轮退避，事件源立即） */
  private async checkAndRepairLongTask(source: string, ctx: common.UIAbilityContext): Promise<void> {
    const task: ObservedLongTask = await this.observeLongTask(ctx);
    if (task.needRecreate) {
      await this.reapplyKeepAlive(source !== 'idle');
      await this.reconcileExtraTasks();
    } else {
      // 长时任务有效：确保循环在跑（幂等，覆盖冷启动恢复路径）并对账清理孤儿
      this.checkLoop.start();
      await this.reconcileExtraTasks();
    }
  }

  /**
   * 对账多余长时任务：历史并发注册产生的多个startBackgroundRunning会在系统中
   * 留下孤儿长时任务（状态仅跟踪其中一条id）。此处停止所有非当前跟踪id的任务，
   * 保证系统中本应用的长时任务恒等于当前跟踪的那一条。
   */
  private async reconcileExtraTasks(): Promise<void> {
    const ctx = this.context;
    if (ctx == undefined) {
      return;
    }
    try {
      const tasks: backgroundTaskManager.ContinuousTaskInfo[] =
        await backgroundTaskManager.getAllContinuousTasks(ctx, true);
      const trackedId = longTaskModel.getContinuousTaskId();
      for (const info of tasks) {
        if (info.continuousTaskId != trackedId) {
          LLog.warn(TAG, `对账：停止多余长时任务 id=${info.continuousTaskId}（当前跟踪=${trackedId}）`);
          await backgroundTaskManager.stopBackgroundRunning(ctx, info.continuousTaskId);
        }
      }
    } catch (e) {
      const err = e as BusinessError;
      LLog.warn(TAG, `对账多余长时任务失败: code=${err.code}, message=${err.message}`);
    }
  }

  // ===================== 通知新鲜度双观察（Promise.all并行，只读不修复） =====================

  /**
   * 观察VPN控制面健康
   *
   * 超过NOTIFY_STALE_MS未收到任何VEA通知（流日志+状态广播）→ 控制面失联。
   * 失联可能是进程死/冻结，也可能是keepalive=0空闲隧道的合法静默——
   * 用"状态查询+临时监听回复"消歧，不在此处直接判定。
   */
  private async observeVpn(): Promise<ObservedVpn> {
    const o: ObservedVpn = { needRestartProcess: false, needRestartService: false };
    const now: number = Date.now();
    if (now - this.freshness.lastNotifyTime <= this.freshness.staleMs) {
      return o; // 通知新鲜：控制面健康
    }
    if (this.isForceRestarting) {
      return o; // 强重启进行中，等待自行恢复
    }
    if (this.freshness.lastAliveConfirmTime > 0 &&
      now - this.freshness.lastAliveConfirmTime < this.freshness.probeSuppressMs) {
      LLog.info(TAG, `控制面检查: 已${Math.floor((now - this.freshness.lastNotifyTime) / 1000)}s无通知，` +
        `${Math.floor((now - this.freshness.lastAliveConfirmTime) / 1000)}s前刚确认存活（抑制窗口内），跳过`);
      return o;
    }
    LLog.warn(TAG,
      `控制面检查: ${Math.floor((now - this.freshness.lastNotifyTime) / 1000)}s未收到任何VEA通知，查询消歧`);
    const reply = await this.queryVeaStatusWithReply();
    if (reply == null) {
      // 超时无回复：VEA运行中但不应答=疑似冻结（未运行会本地自答回复QUERY_NO_RUNNING）。
      // 误杀防护：刚建链30s内不杀——网络切换期VEA主线程常被DNS重解析阻塞数秒，
      // 查询恰好落在阻塞窗口会把"忙"误判成"冻结"，杀掉健康VEA形成拆了又建循环
      if (Date.now() - this.lastStartVpnAt < 30 * 1000) {
        LLog.warn(TAG, '控制面失联消歧: 查询超时但建链30s内（疑似DNS阻塞），本轮按忙跳过');
        this.freshness.lastAliveConfirmTime = Date.now();
        return o;
      }
      LLog.warn(TAG, '控制面失联消歧: 状态查询超时无回复，判定VEA冻结，需重启进程');
      o.needRestartProcess = true;
    } else if (reply.tag === VpnEventTag.QUERY_NO_RUNNING) {
      // 本地自答：VEA进程未运行
      LLog.warn(TAG, '控制面失联消歧: VEA进程未运行，需重启进程');
      o.needRestartProcess = true;
    } else if (reply.vpnThreadRunning === true) {
      // 存活且服务在跑：keepalive=0空闲隧道的合法静默
      this.freshness.lastAliveConfirmTime = Date.now();
      LLog.info(TAG, '控制面失联消歧: VEA存活且服务运行中（空闲静默），无需处理');
    } else {
      // 存活但VPN服务挂起 → 重启服务
      LLog.warn(TAG, '控制面失联消歧: VEA存活但服务未运行，需重启服务');
      o.needRestartService = true;
    }
    return o;
  }

  /**
   * 观察长时任务系统状态
   */
  private async observeLongTask(ctx: common.UIAbilityContext): Promise<ObservedLongTask> {
    const state = await longTaskModel.probeSystemState(ctx);
    if (state !== ContinuousTaskState.RUNNING) {
      LLog.warn(TAG, `长时任务观察: 系统状态=${state}，需重建`);
    }
    return { needRecreate: state !== ContinuousTaskState.RUNNING };
  }

  /**
   * 发送状态查询并等待回复（临时监听，超时返回null）
   *
   * 回复来源：VEA运行中→VEA回复真实状态；VEA未运行→publishVpnStatusQuery
   * 本地自答回复QUERY_NO_RUNNING。回复由subscribeVpnChange统一消费转发。
   */
  private queryVeaStatusWithReply(): Promise<VPNEventStatusParams | null> {
    return new Promise<VPNEventStatusParams | null>((resolve) => {
      let settled: boolean = false;
      this.freshness.replyResolver = (params: VPNEventStatusParams): void => {
        if (settled) {
          return;
        }
        settled = true;
        this.freshness.replyResolver = undefined;
        resolve(params);
      };
      setTimeout(() => {
        if (settled) {
          return;
        }
        settled = true;
        this.freshness.replyResolver = undefined;
        resolve(null);
      }, this.freshness.replyTimeoutMs);
      WireGuard.event.publishVpnStatusQuery();
    });
  }

  /** 消费pending状态回复（subscribeVpnChange每条广播调用一次） */
  private consumeStatusReply(params: VPNEventStatusParams): void {
    const resolver = this.freshness.replyResolver;
    if (resolver == undefined) {
      return;
    }
    if (!isFreshQueryReply(params, Date.now(), this.freshness.replyTimeoutMs)) {
      // 非查询类/陈旧广播不得充当消歧回复：休眠积压的startVpn等曾伪造"存活"证据
      // 导致误判"VEA存活且空闲静默"而漏修复（2026-09-23事故），一律丢弃
      return;
    }
    this.freshness.replyResolver = undefined;
    resolver(params);
  }

  /** 修复：VEA进程死/冻结 → 强制重启（连续失败超限则回滚开关并提示） */
  private async repairVpnProcess(): Promise<void> {
    this.repair.consecutiveFails++;
    if (this.repair.consecutiveFails > this.repair.failLimit) {
      LLog.error(TAG, `连续${this.repair.consecutiveFails - 1}次修复后仍无VEA运行确认，回滚开关并提示失败原因`);
      WireGuard.event.publishVpnThrow('VPN启动失败：VPN进程异常退出');
      WireGuard.config.status.switchOffIntent();
      this.stopLongTaskIfNeeded();
      WireGuard.event.publishVpnNoOpen();
      this.repair.consecutiveFails = 0;
      return;
    }
    LLog.warn(TAG, `修复VPN进程: 第${this.repair.consecutiveFails}次，强制重启VEA`);
    await this.forceRestartVpnService();
  }

  /** 修复：VEA存活但服务挂起 → 重启服务（VEA运行中，runWGConfig走热切换路径；连续失败超限回滚） */
  private async repairVpnService(): Promise<void> {
    this.repair.consecutiveFails++;
    if (this.repair.consecutiveFails > this.repair.failLimit) {
      LLog.error(TAG, `连续${this.repair.consecutiveFails - 1}次修复后服务仍未恢复，回滚开关并提示失败原因`);
      WireGuard.event.publishVpnThrow('VPN启动失败：VPN服务未能恢复');
      WireGuard.config.status.switchOffIntent();
      this.stopLongTaskIfNeeded();
      WireGuard.event.publishVpnNoOpen();
      this.repair.consecutiveFails = 0;
      return;
    }
    const configId: number | undefined = WireGuard.config.runArg.getConfigId();
    const dbConf = WireGuard.config.runArg.getDbConf();
    if (configId == undefined || dbConf == undefined) {
      LLog.warn(TAG, '修复VPN服务: runArg无缓存配置，无法重启服务');
      return;
    }
    LLog.warn(TAG, `修复VPN服务: 第${this.repair.consecutiveFails}次，VEA运行中重启服务`);
    // 系统自动恢复：沿用已记录的本端端口，socket在同一端口恢复
    await WireGuard.runWGConfig(configId, dbConf, true, false);
  }

  /**
   * 绑定UIAbilityContext并启动VPN保活事件驱动
   *
   * 由UIAbility.onCreate调用。执行：
   * 1. 注册长时任务取消监听（打印取消原因）
   * 2. 订阅VPN状态变化/流日志事件（驱动保活状态机）
   * 3. 主动查询VPN状态（若VEA运行中会回广播，自动恢复保活与通知）
   *
   * @param context UIAbilityContext
   */
  attach(context: common.UIAbilityContext): void {
    if (this.context != undefined) {
      LLog.info(TAG, '已绑定，忽略重复attach');
      return;
    }
    this.context = context;
    LLog.info(TAG, 'VPN保活管理器attach');

    // 多语言取值入口：注入 resourceManager（通知/解析测试等文案按当前应用语言取值）
    WgStrings.init(context.resourceManager);

    // 1. 注册长时任务系统事件监听（取消/挂起/激活），感知系统真实保活状态
    try {
      backgroundTaskManager.on('continuousTaskCancel', this.onTaskCancelCb);
    } catch (error) {
    }
    try {
      backgroundTaskManager.on('continuousTaskSuspend', this.onTaskSuspendCb);
    } catch (error) {
    }
    try {
      backgroundTaskManager.on('continuousTaskActive', this.onTaskActiveCb);
    } catch (error) {
    }

    // 2. 订阅VPN事件（程序运行即注册）
    this.subscribeVpnChange();
    this.subscribeVpnStreamLogs();

    // 3. 网络开启/关闭/变化 → 刷新网络残留诊断全局状态（设置页「修复网络」小字展示）
    this.registerNetStateObserver();

    // 4. 主动查询VPN状态
    this.queryVpnStatus();
  }

  /**
   * 注册网络状态监听（网络开启/关闭/变化时刷新网络残留诊断全局状态）
   */
  private registerNetStateObserver(): void {
    if (this.netStateConnection != undefined) {
      return;   // 防重复注册
    }
    try {
      this.netStateConnection = connection.createNetConnection();
      this.netStateConnection.on('netAvailable', () => {
        LLog.info(TAG, '网络可用，刷新网络残留诊断');
        this.refreshNetworkDiagnosis().catch(() => {});
      });
      this.netStateConnection.on('netLost', () => {
        LLog.info(TAG, '网络丢失，刷新网络残留诊断');
        this.refreshNetworkDiagnosis().catch(() => {});
      });
      this.netStateConnection.register(() => {
        LLog.info(TAG, '网络状态监听注册成功');
        // 首次诊断：注册即刷新一次全局状态
        this.refreshNetworkDiagnosis().catch(() => {});
      });
    } catch (e) {
      LLog.error(TAG, `注册网络状态监听失败: ${JSON.stringify(e)}`);
    }
  }

  private unregisterNetStateObserver(): void {
    if (this.netStateConnection == undefined) {
      return;
    }
    try {
      this.netStateConnection.unregister(() => {
        LLog.info(TAG, '网络状态监听注销成功');
      });
    } catch (e) {
      LLog.error(TAG, `注销网络状态监听失败: ${JSON.stringify(e)}`);
    }
    this.netStateConnection = undefined;
  }

  /**
   * 解除绑定并清理所有保活资源
   *
   * 由UIAbility.onDestroy调用。执行：
   * 1. 取消VPN事件订阅
   * 2. 停止长时任务与后台隧道健康守护
   * 3. 注销长时任务系统事件监听
   */
  detach(): void {
    if (this.context == undefined) {
      return;
    }
    LLog.info(TAG, 'VPN保活管理器detach');
    this.unsubscribeVpnChange();
    this.unsubscribeVpnStreamLogs();
    this.unregisterNetStateObserver();
    this.stopLongTaskIfNeeded();
    try {
      backgroundTaskManager.off('continuousTaskCancel', this.onTaskCancelCb);
    } catch (error) {
    }
    try {
      backgroundTaskManager.off('continuousTaskSuspend', this.onTaskSuspendCb);
    } catch (error) {
    }
    try {
      backgroundTaskManager.off('continuousTaskActive', this.onTaskActiveCb);
    } catch (error) {
    }
    this.context = undefined;
  }

  /**
   * UIAbility回到前台钩子
   *
   * VPN运行中时立即做一次隧道健康检查（后台守护定时器在长时任务运行期间持续执行，
   * 此处为补充即时检查，保证用户打开App时第一时间恢复）。
   */
  onAppForeground(): void {
    if (this.context == undefined) {
      return;
    }
    if (WireGuard.config.status.getConfig().isOpen()) {
      WireGuard.event.publishVpnStatusQuery();
      // 立即触发一轮检查（信号唤醒；若恰有轮次在执行则合并丢弃，该轮已覆盖）
      this.checkLoop.signal('foreground');
    }
  }

  /**
   * UIAbility退到后台钩子
   *
   * VPN运行中时确保长时任务真实有效：若长时任务被系统取消/挂起，
   * 或从未启动，则重新申请保活（而非仅凭内存ID判断）。
   */
  onAppBackground(): void {
    if (this.context == undefined) {
      return;
    }
    this.checkLoop.signal('background');
  }

  /**
   * 重新申请保活（空闲周期轮带指数退避）
   *
   * 系统取消/挂起长时任务后立即重新申请是VPN刚需，但若申请被系统持续拒绝
   * （如策略不允许、参数异常），高频重试会与系统策略形成对抗空耗电。
   * 空闲周期轮（force=false）连续失败时按 30s→60s→120s…指数退避（上限10分钟）；
   * 事件/用户源（force=true）绕过退避立即申请。
   * 申请后按实际结果更新失败计数，成功归零。
   */
  private async reapplyKeepAlive(force: boolean): Promise<void> {
    const now = Date.now();
    const backoff = Math.min(this.reapply.baseIntervalMs * Math.max(1, this.reapply.failures),
      this.reapply.maxIntervalMs);
    if (!force && this.reapply.lastTime > 0 && (now - this.reapply.lastTime) < backoff) {
      LLog.info(TAG, `重新申请保活被退避抑制(连续失败${this.reapply.failures}次, 退避${backoff / 1000}s)`);
      return;
    }
    this.reapply.lastTime = now;
    await this.startVpnKeepAlive();
    if (longTaskModel.isRunning()) {
      this.reapply.failures = 0;
    } else {
      this.reapply.failures++;
    }
  }

  // ===================== VPN事件订阅 =====================

  /**
   * 主动查询VPN状态
   *
   * 若VPN Extension进程运行中，发送状态查询广播；
   * VEA收到后会publishVpnChange回复最新状态，经subscribeVpnChange自动恢复保活。
   * 若VEA未运行，仅记录日志（本地状态由后续事件/用户操作纠正）。
   */
  private queryVpnStatus(): void {
    WireGuard.tools.isVpnExtensionRunning().then((running: boolean) => {
      if (running) {
        WireGuard.event.publishVpnStatusQuery();
        LLog.info(TAG, 'VPN Extension运行中，已发送状态查询请求');
      } else {
        LLog.info(TAG, 'VPN Extension未运行，无需查询状态');
      }
    }).catch((e: Error) => {
      LLog.error(TAG, `检测VPN进程状态异常: ${e.message}`);
    });
  }

  /**
   * 注册VPN状态变化监听
   *
   * 【意图驱动的新状态机】长时任务启停不再由VPN服务状态控制（由onSwitchOn/onSwitchOff跟随用户开关），
   * 事件仅用于：校正真实运行状态(running)、冷启动意图恢复、异常回滚意图、守护兜底与网络清理确认。
   *
   * - vpnThreadRunning=true：
   *   - VPN_SERVICE_STOPPED → V2 STOP(用户关闭)后VEA存活：停守护并更新通知
   *   - VPN_TUNNEL_STALE → 隧道失效热重连
   *   - running=true(实际运行) → 若意图未开(冷启动恢复)则补意图；并确保保活兜底
   *   - running=false(如ON_CREATE中间态) → 仅确保意图开启时保活仍在(幂等)，不动意图
   * - vpnThreadRunning=false（进程关闭）：
   *   - 意图开启 → 若为强制重启中间态则保留意图与保活；否则判定异常/进程关闭 → 回滚意图并停保活
   *   - 意图已关(用户主动关闭) → 停保活(幂等)
   *   - STOP_VPN → 确认VPN网络清理完成（路由/DNS不残留，重启中间态除外）
   */
  private subscribeVpnChange(): void {
    if (this.vpnChangeCancel != undefined) {
      return;
    }
    this.vpnChangeCancel = WireGuard.event.subscribeVpnChange((params) => {
      // 注意：subscribeVpnChange内部已自动调用syncFromVpnProcess把params.status同步到本地AppStorageV2，
      // 意图字段(isSwitchOpen/switchConfigId)不会被覆盖，仅running/runningConfigId被校正。
      // 任何VEA广播都是控制面存活信号：刷新新鲜度基准 + 消费pending状态查询回复
      this.freshness.lastNotifyTime = Date.now();
      this.consumeStatusReply(params);
      const tag = params.tag as VpnEventTag;
      const status = WireGuard.config.status.getConfig();
      LLog.info(TAG,
        `收到VPN状态变化广播: isOpen=${params.isOpen}, tag=${tag}, vpnThreadRunning=${params.vpnThreadRunning}, ` +
          `switchIntent=${status.isSwitchOpen}/${status.switchConfigId}`);

      // ===== 运行状态条同步（主页固定单行窗体，按广播事实驱动阶段推进） =====
      if (tag === VpnEventTag.START_VPN) {
        // 记录最近一次建链成功时刻：误杀防护用（新生命30s内不做冻结击杀）
        this.lastStartVpnAt = Date.now();
        // 新会话开启（含热切换到新配置）：重置连接确认与心跳，等待流日志证明链路可用
        vpnRunStatusState.running = true;
        vpnRunStatusState.runningConfigId =
          status.runningConfigId != undefined ? status.runningConfigId : -1;
        vpnRunStatusState.handshakeOk = false;
        vpnRunStatusState.lastHeartbeatTime = 0;
        vpnRunStatusState.lastOutboundTime = 0;
        vpnRunStatusState.socketError = '';
        vpnRunStatusState.phase = VpnRunPhase.SERVICE_UP;
        vpnRunStatusState.phaseAt = Date.now();
      } else if (tag === VpnEventTag.QUERY_STATUS && params.vpnThreadRunning === true && status.running === true) {
        // 冷启动恢复（App重启而VPN运行中）：对齐运行事实，不重置心跳（由后续流日志自然刷新）。
        // DTO不带握手时刻：已有确认→稳态已连接（phaseAt=0不展示"握手成功"过渡），
        // 否则先按"服务已启动等待握手"呈现，随后成功入站数据会隐含确认连接
        vpnRunStatusState.running = true;
        vpnRunStatusState.runningConfigId =
          status.runningConfigId != undefined ? status.runningConfigId : -1;
        if (vpnRunStatusState.phase !== VpnRunPhase.STOPPING
          && vpnRunStatusState.phase !== VpnRunPhase.STOPPED) {
          // 关闭中/关闭成功展示期内不被查询回复改写（拆除中VEA的status.running仍为true）
          vpnRunStatusState.phase = vpnRunStatusState.handshakeOk
            ? VpnRunPhase.CONNECTED : VpnRunPhase.SERVICE_UP;
          vpnRunStatusState.phaseAt = vpnRunStatusState.handshakeOk ? 0 : Date.now();
        }
      } else if (params.vpnThreadRunning === false || tag === VpnEventTag.VPN_SERVICE_STOPPED
        || tag === VpnEventTag.THROW || tag === VpnEventTag.NO_START_VPN) {
        // 会话结束：进程关闭 / 服务停止（V2 STOP）/ 运行异常 / 启动失败（含VEA onDestroy迟到的STOP_VPN）
        vpnRunStatusState.onSessionEnd(this.isForceRestarting);
      }

      if (tag === VpnEventTag.QUERY_NO_RUNNING) {
        // 查询时VEA未运行：信息事件（发布时不带vpnThreadRunning），不落入下方
        // "进程关闭"分支回滚开关意图（启动窗口期回前台触发查询是正常中间态）。
        // 但开关宽限期（8s）外且意图开启 = VEA真死（系统杀/冻结后死亡）：
        // 不再等90s通知陈旧超时的控制面消歧（那条路仍兜底），立即强制重启修复，
        // 意图保持开实现自动恢复；连续修复失败超限时由 repairVpnProcess 回滚并提示
        const graceStatus = WireGuard.config.status.getConfig();
        if (graceStatus.isSwitchOpen && !this.isForceRestarting
          && (Date.now() - graceStatus.lastSwitchOnTime) >= this.params.switchGraceMs) {
          LLog.warn(TAG, 'QUERY_NO_RUNNING：VEA未运行且非启动窗口（意图开启），立即触发强制重启修复');
          // 强重启中间态：状态条保持"服务运行等待握手"，不显示陈旧的已连接
          vpnRunStatusState.onSessionEnd(true);
          this.repairVpnProcess()
            .catch((e: BusinessError): void => {
              LLog.error(TAG, { error: e, message: 'QUERY_NO_RUNNING触发的进程修复异常' });
            });
        } else {
          LLog.info(TAG, 'QUERY_NO_RUNNING：VEA未运行（启动窗口/意图已关/强重启中），忽略');
        }
        return;
      }

      if (params.vpnThreadRunning === true) {
        // 运行确认到达=修复成功：清零连续修复失败计数
        this.repair.consecutiveFails = 0;
        if (tag === VpnEventTag.VPN_SERVICE_STOPPED) {
          // V2 STOP action（用户关闭流程）→ 意图已关，停守护并更新通知
          this.onVpnServiceStopped();
          return;
        }
        if (tag === VpnEventTag.VPN_TUNNEL_STALE) {
          LLog.warn(TAG, 'VPN隧道失效（握手超时），通知VEA重连');
          this.ensureKeepAliveWhenIntendedOn(params.connectedIps);
          WireGuard.event.publishVpnReconnectRequest();
          return;
        }
        // START_VPN / QUERY_STATUS / ON_CREATE
        if (status.running === true) {
          // VPN实际运行中
          if (!status.isSwitchOpen && status.runningConfigId != undefined) {
            if (status.hasLocalOff) {
              // 本进程内用户明确关闭过开关 → 这不是冷启动恢复，
              // 而是用户关闭后在途的启动指令完成（如快速开关后参数直传启动晚到），必须拆除
              LLog.warn(TAG, `VPN运行但本进程有过用户关闭意图(tag=${tag})，判定陈旧启动，下发STOP并关闭VEA`);
              this.teardownStaleStart();
              return;
            }
            // 冷启动恢复：主进程新起但VPN仍在运行（用户此前开启未关闭）→ 补全用户意图
            LLog.info(TAG, `VPN实际运行但意图未开(configId=${status.runningConfigId})，冷启动恢复意图`);
            WireGuard.config.status.switchOnIntent(status.runningConfigId);
          }
          // 注意：running配置与意图配置不一致时不改写用户意图（用户意图权威，
          // 由启动确认看门狗驱动VEA向意图收敛），广播只反映事实
          // 意图开启时确保保活兜底（防 onSwitchOn 丢失/冷启动）
          this.ensureKeepAliveWhenIntendedOn(params.connectedIps);
        } else {
          // running=false（ON_CREATE/查询到服务未运行等中间态）：
          // 不修改用户意图（启动中/恢复中等场景开关保持），意图开启时确保保活仍在
          this.ensureKeepAliveWhenIntendedOn(params.connectedIps);
        }
      } else {
        // ===== VPN进程关闭(vpnThreadRunning=false) =====
        if (status.isSwitchOpen) {
          if (this.isForceRestarting) {
            // 强重启恢复的中间态：保留意图与保活，等待随后的START_VPN重建
            LLog.warn(TAG, `强重启中间态(VEA关闭,tag=${tag})，保留意图与保活`);
            return;
          }
          // 开关刚开启的宽限期内（切换/启动进行中），VEA的中间态关闭广播
          // （如旧配置STOP_VPN晚到）不视为进程死亡；显式的THROW启动失败仍照常回滚
          if (tag !== VpnEventTag.THROW &&
            (Date.now() - status.lastSwitchOnTime) < this.params.switchGraceMs) {
            LLog.info(TAG, `开关宽限期内收到${tag}关闭广播，视为切换中间态，保留意图与保活`);
            return;
          }
          // 意图开启但进程关闭且非主动恢复 → 判定为异常/进程被杀
          LLog.warn(TAG, `VPN进程关闭但开关仍开(tag=${tag})，判定异常，回滚开关意图并停止保活`);
          WireGuard.config.status.switchOffIntent();
          this.stopLongTaskIfNeeded();
        } else {
          // 意图已关（用户主动关闭流程）→ 停保活（幂等）
          this.stopLongTaskIfNeeded();
        }
        // VPN关闭后确认网络清理完成（检查VPN bearerType是否已移除）
        if (tag === VpnEventTag.STOP_VPN) {
          this.confirmVpnNetworkCleanup();
        }
      }
    });
    LLog.info(TAG, '已注册VPN状态变化监听');
  }

  /**
   * 拆除陈旧启动建立的VPN
   *
   * 场景：用户快速开→关后，在途的启动指令（如API22+参数直传启动）晚到并建立了隧道。
   * 此时用户的关闭流程已执行过（意图已关、保活已停），但当时的STOP未能命中尚未
   * 启动的VEA，因此这里补发STOP——VEA确认任务关闭后自行关闭进程，收敛到用户意图。
   */
  private teardownStaleStart(): void {
    WireGuard.event.publishVpnConfigRequest({ action: VpnConfigAction.STOP });
    LLog.info(TAG, '已下发陈旧启动拆除指令，VEA确认后自行关闭');
  }

  /**
   * 注册VPN流日志监听
   *
   * 流日志包含每个Peer的实时流量统计和握手事件，
   * 用于更新后台通知中的流量数据和最后握手时间，
   * 并更新时间戳供隧道健康守护判断隧道活性。
   */
  private subscribeVpnStreamLogs(): void {
    if (this.vpnStreamLogCancel != undefined) {
      return;
    }
    this.vpnStreamLogCancel = WireGuard.event.subscribeVpnStreamLogs((log: StreamLogMessage) => {
      // 流日志也是VEA存活信号（哪怕SOCKET_ERROR也证明进程活着在尝试）
      this.freshness.lastNotifyTime = Date.now();
      longTaskModel.updateStreamLog(log);
      // 更新最后收到流日志的时间（隧道健康守护依赖此判断是否有任何活动）
      const now = Date.now();
      this.tunnel.lastStreamLogTime = now;
      // 运行状态条数据同步（主页固定单行窗体）
      if (log.success) {
        if (log.direction === StreamDirection.RECEIVE) {
          // 成功入站=心跳；握手响应成功=连接成功确认
          vpnRunStatusState.lastHeartbeatTime = now;
          if (log.messageType === MessageType.HANDSHAKE_RESPONSE) {
            vpnRunStatusState.handshakeOk = true;
            // 阶段推进仅在会话进行中（STOPPING/STOPPED后迟到的握手包不回切阶段）
            if (vpnRunStatusState.phase === VpnRunPhase.SERVICE_UP
              || vpnRunStatusState.phase === VpnRunPhase.HANDSHAKING
              || vpnRunStatusState.phase === VpnRunPhase.CONNECTED) {
              vpnRunStatusState.phase = VpnRunPhase.CONNECTED;
              vpnRunStatusState.phaseAt = now; // "握手成功，已连接"过渡文案起点
            }
          } else if (!vpnRunStatusState.handshakeOk) {
            // 成功入站数据包隐含会话密钥有效=连接已确认（冷启动恢复场景链路早已握手，
            // 或显式响应日志缺失时的兜底）；phaseAt=0不展示"握手成功"过渡
            vpnRunStatusState.handshakeOk = true;
            if (vpnRunStatusState.phase === VpnRunPhase.SERVICE_UP
              || vpnRunStatusState.phase === VpnRunPhase.HANDSHAKING) {
              vpnRunStatusState.phase = VpnRunPhase.CONNECTED;
              vpnRunStatusState.phaseAt = 0;
            }
          }
        } else {
          vpnRunStatusState.lastOutboundTime = now;
          if (!vpnRunStatusState.handshakeOk
            && (vpnRunStatusState.phase === VpnRunPhase.SERVICE_UP
              || vpnRunStatusState.phase === VpnRunPhase.STARTING)) {
            // 会话未确认前的成功出站=握手发起包已发出（数据包仅在握手后才可能成功）
            vpnRunStatusState.phase = VpnRunPhase.HANDSHAKING;
          }
        }
        // 成功流日志证明链路可用，清除socket异常提示
        if (vpnRunStatusState.socketError !== '') {
          vpnRunStatusState.socketError = '';
        }
      }
      if (log.messageType === MessageType.SOCKET_ERROR) {
        vpnRunStatusState.socketError = log.msg;
        vpnRunStatusState.socketErrorTime = now;
      }
      if (log.messageType === MessageType.SOCKET_ERROR) {
        // 链路异常事件计入外发活动：证明发送侧仍在尝试，武装失效判定
        this.tunnel.lastOutboundTime = now;
      } else {
        if (log.direction === StreamDirection.SEND) {
          // 外发活动（心跳/数据/握手尝试，无论成败）武装失效判定
          this.tunnel.lastOutboundTime = now;
        }
        if (log.direction === StreamDirection.RECEIVE && log.success) {
          // 成功入站是隧道活性的唯一可信依据（外发握手尝试不代表对端可达）
          this.tunnel.lastInboundTime = now;
        }
      }
    });
    LLog.info(TAG, '已注册VPN流日志监听');
  }

  private unsubscribeVpnChange(): void {
    if (this.vpnChangeCancel != undefined) {
      this.vpnChangeCancel.cancel();
      this.vpnChangeCancel = undefined;
      LLog.info(TAG, '已取消VPN状态变化监听');
    }
  }

  private unsubscribeVpnStreamLogs(): void {
    if (this.vpnStreamLogCancel != undefined) {
      this.vpnStreamLogCancel.cancel();
      this.vpnStreamLogCancel = undefined;
      LLog.info(TAG, '已取消VPN流日志监听');
    }
  }

  // ===================== 保活状态机 =====================

  /**
   * 启动VPN保活（长时任务 + 通知 + 检查循环）
   *
   * 由保活检查轮（reapplyKeepAlive）调用：调用前已在本轮probe确认
   * 长时任务系统状态非RUNNING，此处只需清掉内存残留候选后重新申请。
   * 流程：复位通知数据 → 确保候选无残留 → 启动长时任务 → 启动检查循环 → 通知权限。
   *
   * @param connectedIps 连接IP数据（可选，来自VPN状态广播）
   */
  private async startVpnKeepAlive(connectedIps?: Record<number, string>): Promise<void> {
    const ctx = this.context;
    if (ctx == undefined) {
      LLog.warn(TAG, '启动保活失败：context未绑定');
      return;
    }

    // 重新激活保活：复位V2 STOP残留的"服务已停止"通知标记
    longTaskModel.setServiceStopped(false);

    // 缓存连接IP和配置信息
    if (connectedIps) {
      longTaskModel.updateVpnData({ connectedIps: connectedIps });
    }
    // 从RunArg缓存读取配置名和目标端点
    const dbConf = WireGuard.config.runArg.getDbConf();
    if (dbConf) {
      const endpoints: Record<number, string> = {};
      dbConf.conf.peers.forEach((peer, index) => {
        endpoints[index] = `${peer.endpoint.ipStrOrDomain}:${peer.endpoint.port}`;
      });
      longTaskModel.updateVpnData({
        configName: dbConf.name,
        targetEndpoints: endpoints,
      });
    }
    // 内存候选残留但系统侧已失效（本轮probe已确认非RUNNING）→ 重置后重新申请
    if (longTaskModel.isRunning()) {
      longTaskModel.resetTaskState();
    }

    // 2. 启动长时任务
    try {
      await longTaskModel.startLongTask(ctx);
    } catch (e) {
      LLog.error(TAG, `启动长时任务失败: ${(e as Error).message}`);
      return;
    }
    // 长时任务启动成功 → 检查循环进入空闲周期（幂等）
    this.checkLoop.start();

    // 3. 处理通知权限
    try {
      const enabled = await notificationManager.isNotificationEnabled();
      if (!enabled) {
        await notificationManager.requestEnableNotification(ctx);
      }
      // 权限就绪，刷新通知（将缓存数据一次性刷出）
      longTaskModel.publishNotification();
    } catch (e) {
      const err = e as BusinessError;
      LLog.warn(TAG, `通知权限处理失败: code=${err.code}, message=${err.message}`);
      // 授权失败不刷新通知，长时任务仍在运行，后续定时器会持续尝试
    }
  }

  /**
   * VPN服务已停止但VEA进程存活（V2 STOP action）
   */
  private onVpnServiceStopped(): void {
    LLog.info(TAG, 'VPN服务已停止（VEA进程存活），更新通知');
    // VPN服务已停止（isOpen=false）：检查循环停止（下次激活自动重启），通知循环保活锚点
    this.checkLoop.stop();
    longTaskModel.setServiceStopped(true);
    longTaskModel.publishNotification();
    // 明确回复到达（网络已拆干净）：确认系统DNS/网络已恢复
    this.confirmVpnNetworkCleanup();
    // VEA已完成拆除并广播serviceStopped=明确请求进程关闭（进程关闭权在主进程）。
    // 该广播可能来自开关事务之外的路径（强重启发STOP、onCreate异常、配置轮询超时）——
    // 无论来源统一在此收敛关闭，杜绝"聋壳进程滞留"（滞留后所有指令打到已聋的VEA
    // 全部丢失，开关回执永远超时，只能重启手机恢复）。事务内关闭与此共享去重，幂等。
    this.closeVpnExtensionProcess().then((closed: boolean) => {
      if (!closed) {
        LLog.error(TAG, 'VEA进程关闭校验重试耗尽，进程可能滞留（下次开启前需确认关闭）');
      }
    });
  }

  /** VEA进程关闭进行中：并发触发（开关事务/状态机）共享同一次在途关闭，避免重复stop */
  private closingVea?: Promise<boolean>;

  /**
   * 关闭VEA进程（进程关闭权在主进程）+ 关闭校验重试
   *
   * VEA收到STOP后已全聋（不再监听任何指令）：若进程滞留未关闭，后续指令会
   * 打到聋壳丢失——必须校验进程确实退出，滞留则重试关闭。
   * 并发调用共享同一次在途关闭；进程已退出时走快速校验路径立即返回。
   *
   * @returns true=进程确认已退出
   */
  async closeVpnExtensionProcess(): Promise<boolean> {
    if (this.closingVea != undefined) {
      return this.closingVea;
    }
    this.closingVea = this.doCloseVpnExtensionProcess().finally(() => {
      this.closingVea = undefined;
    });
    return this.closingVea;
  }

  private async doCloseVpnExtensionProcess(): Promise<boolean> {
    // 锁定目标PID：校验只针对本次目标进程——关闭期间若强重启/用户操作拉起了新VEA，
    // PID变化=旧目标已退出，新进程是合法新生，绝不可误杀（否则新隧道被拆、意图回滚）
    const targetPid: number | undefined = await WireGuard.tools.getVpnExtensionPid();
    if (targetPid == undefined) {
      LLog.info(TAG, '关闭VEA: 目标进程不存在，无需关闭');
      return true;
    }
    const maxAttempts: number = 3;
    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      try {
        const bundleInfo = bundleManager.getBundleInfoForSelfSync(bundleManager.BundleFlag.GET_BUNDLE_INFO_DEFAULT);
        await vpnExtension.stopVpnExtensionAbility({
          deviceId: '',
          bundleName: bundleInfo.name,
          abilityName: 'WGVpnExtAbility',
        });
      } catch (e) {
        LLog.warn(TAG, `关闭VEA#${attempt}调用失败(进程可能已退出): ${JSON.stringify(e)}`);
      }
      // 校验目标进程确实退出（3s内轮询）
      const deadline: number = Date.now() + 3000;
      while (Date.now() < deadline) {
        try {
          const pid = await WireGuard.tools.getVpnExtensionPid();
          if (pid == undefined) {
            LLog.info(TAG, `VEA进程已关闭(第${attempt}次尝试)`);
            return true;
          }
          if (pid !== targetPid) {
            // 旧目标已退出，当前是新拉起的合法VEA——关闭目标已达成，立即收手
            LLog.info(TAG, `VEA旧目标(${targetPid})已退出，新进程(${pid})为合法新生，停止关闭`);
            return true;
          }
        } catch (e) {
          // 查询失败继续轮询
        }
        await new Promise<void>((resolve) => setTimeout(resolve, 300));
      }
      LLog.warn(TAG, `关闭VEA#${attempt}后进程仍存活，重试关闭`);
    }
    return false;
  }

  private stopLongTaskIfNeeded(): void {
    const ctx = this.context;
    if (ctx == undefined) {
      return;
    }
    // 长时任务停止 → 检查循环同步停止
    this.checkLoop.stop();
    longTaskModel.stopLongTask(ctx);
  }

  // ===================== 后台隧道健康守护 =====================

  /**
   * 隧道健康检查（检查循环每轮顺带执行，自门控）
   *
   * 【定位】最外层兜底，非隧道内判定的重复：隧道内的失效判定与自愈由C层
   * 心跳线程完成（握手失联判死→SOCKET_ERROR→VEA重建）。本检查覆盖的是
   * "VEA进程死亡/冻结导致C层无法上报"的场景——此时流日志整体停更，
   * 由主进程观测发现并触发强重启。
   *
   * 【判死双条件】
   * 1. 连续3分钟无成功入站（RECEIVE且success）——外发握手尝试不代表对端可达，
   *    只有成功入站（握手响应/数据）才能证明隧道真实可用；
   * 2. 近2分钟内有外发活动（SEND流日志/SOCKET_ERROR事件）——keepalive=0且空闲的隧道
   *    没有外发信号，无法区分"空闲"与"失效"，此时不做判定，避免无意义重连空转。
   *
   * 恢复策略（两级）：
   * 1. 热重连：发送RECONNECT_REQUEST，VEA若存活则执行整体重建（重新解析域名端点，
   *    socket在已记录的本端端口上恢复）
   * 2. 强重启：热重连后仍超10分钟无数据（VEA冻结收不到事件），强制重启VEA进程
   *
   * 隧道内的心跳失联由C层在原socket上重新握手自愈，不产生"无入站"；走到这里说明
   * 重新握手也拿不到应答（对端不可达或域名端点已变）。
   * 有节流：热重连至少间隔2分钟；强重启至少间隔2分钟，避免无效轰炸。
   */
  private checkVpnTunnelHealth(): void {
    if (!WireGuard.config.status.getConfig().isOpen()) {
      return;
    }
    if (this.tunnel.lastStreamLogTime <= 0) {
      return; // 启动初期尚未收到任何流日志，不做判定
    }
    const now: number = Date.now();
    const inboundIdleMs: number = now - this.tunnel.lastInboundTime;
    if (inboundIdleMs <= this.tunnel.inboundStaleMs) {
      return; // 近期有成功入站，隧道健康
    }
    if ((now - this.tunnel.lastOutboundTime) > this.tunnel.outboundWindowMs) {
      // 无入站且无外发：keepalive=0的空闲隧道，无法区分空闲与失效，跳过
      LLog.info(TAG, `隧道健康检查: ${Math.floor(inboundIdleMs / 1000)}s无入站且近${this.tunnel.outboundWindowMs /
        1000}s无外发（空闲隧道），跳过判定`);
      return;
    }
    LLog.warn(TAG, `隧道健康检查: ${Math.floor(inboundIdleMs / 1000)}s无成功入站且外发活跃，判定隧道疑似失效`);

    if (inboundIdleMs > this.tunnel.forceRestartStaleMs &&
      (now - this.tunnel.lastForceRestartTime) > this.tunnel.reconnectMinIntervalMs) {
      // 热重连无效，VEA可能被冻结/卡死 → 强制重启VEA
      this.tunnel.lastForceRestartTime = Date.now();
      this.forceRestartVpnService();
    } else if ((now - this.tunnel.lastReconnectRequestTime) > this.tunnel.reconnectMinIntervalMs) {
      // 热重连
      LLog.warn(TAG, '隧道健康检查: 发送RECONNECT_REQUEST热重连');
      WireGuard.event.publishVpnReconnectRequest();
      this.tunnel.lastReconnectRequestTime = Date.now();
    }
  }

  /**
   * 强制重启VEA进程（兜底恢复）
   *
   * 场景：VEA被系统冻结，收不到RECONNECT_REQUEST等CommonEvent，
   * 热重连无法生效。此时发STOP（VEA确认后自行关闭进程），等待其退出后
   * 利用runArg缓存的配置从零重建VPN连接。
   *
   * 依赖状态机：stop → VEA广播STOP_VPN → 主进程停长时任务；
   * 随后start → VEA onCreate启动 → 广播START_VPN → 主进程重启长时任务+健康守护。
   */
  private async forceRestartVpnService(): Promise<void> {
    const configId: number | undefined = WireGuard.config.runArg.getConfigId();
    const dbConf = WireGuard.config.runArg.getDbConf();
    if (configId == undefined || dbConf == undefined) {
      LLog.warn(TAG, '强重启VEA失败：runArg无缓存配置，无法自动恢复');
      return;
    }
    LLog.warn(TAG, `强重启VEA: configId=${configId}`);
    // 置恢复标志：期间VEA会广播STOP_VPN(vpnThreadRunning=false)，
    // 状态机据此保留开关意图与保活，避免把"主动恢复"误判为"异常进程关闭"而回滚开关。
    this.isForceRestarting = true;
    try {
      // 1. 关闭：通知式，发STOP给VEA执行拆除（拆除完成VEA广播serviceStopped，
      //    状态机收到后关闭进程）。关闭异常（如指令丢失）不阻断后续重启，故独立捕获
      try {
        await WireGuard.runWGConfig(configId, dbConf, false);
      } catch (stopErr) {
        LLog.warn(TAG, `强重启VEA-关闭失败(继续重启流程): ${(stopErr as Error).message}`);
      }
      // 2. 轮询等待VEA完全退出（避免启动竞态：start时若检测到VEA仍在运行会走SWITCH而非重启）
      const deadline = Date.now() + 6000;
      let exited = false;
      while (Date.now() < deadline) {
        if (!(await WireGuard.tools.isVpnExtensionRunning())) {
          exited = true;
          break;
        }
        await new Promise<void>((resolve) => setTimeout(resolve, 500));
      }
      // VEA可能已冻结（收不到STOP广播）或serviceStopped关闭链路未生效——
      // 进程仍在时主进程直接关闭（进程关闭权在主进程），否则SWITCH会打到聋壳丢失
      if (!exited) {
        LLog.warn(TAG, '强重启VEA-轮询超时进程仍存活，主进程直接关闭');
        const closed = await this.closeVpnExtensionProcess();
        if (!closed) {
          LLog.error(TAG, '强重启VEA-进程关闭失败，SWITCH可能丢失（已聋壳），后续修复轮继续收敛');
        }
      }
      // 3. 重启前复查用户意图：关闭流程可能在本重启期间执行（runArg已被清空），
      //    此时若继续启动，会把用户已关闭的VPN重新拉起并重新缓存runArg
      if (!WireGuard.config.status.getConfig().isSwitchOpen) {
        LLog.warn(TAG, '强重启VEA-重启前检测到开关已关闭，中止启动');
        return;
      }
      // 4. 重新启动（VEA未运行 → startVpnExtensionAbility带参直传）。
      //    系统自动恢复：沿用已记录的本端端口，socket在同一端口恢复
      await WireGuard.runWGConfig(configId, dbConf, true, false);
      LLog.info(TAG, '强重启VEA-启动指令已发送');
    } catch (e) {
      LLog.error(TAG, `强重启VEA异常: ${(e as Error).message}`);
    } finally {
      this.isForceRestarting = false;
    }
  }

  // ===================== VPN网络清理确认 =====================

  /**
   * VPN关闭后确认网络清理完成
   *
   * 仅检测默认网络是否仍挂VPN bearer——bearer移除即系统已完整注销VPN网络
   * （路由+DNS随网络注销恢复）。
   * 不比对DNS列表：用户配置的VPN DNS常与物理网络DNS重合（公共DNS/路由器DNS），
   * 交集命中不代表残留（实测误报）。重试耗尽仍挂VPN bearer → THROW提示开关WiFi
   * （真残留：系统未注销VPN网络）。
   */
  private async confirmVpnNetworkCleanup(): Promise<void> {
    const maxRetries: number = 3;
    const retryInterval: number = 2000;
    for (let i = 0; i < maxRetries; i++) {
      try {
        const netHandle = connection.getDefaultNetSync();
        if (netHandle.netId === 0) {
          LLog.info(TAG, `VPN网络清理确认: 无默认网络(${i + 1}/${maxRetries})，跳过检查`);
          return;
        }
        const capInfo = await connection.getNetCapabilities(netHandle);
        const hasVpnBearer = capInfo.bearerTypes.includes(connection.NetBearType.BEARER_VPN);
        if (!hasVpnBearer) {
          LLog.info(TAG, `VPN网络清理确认: VPN bearer已移除(${i + 1}/${maxRetries})`);
          return;
        }
        LLog.warn(TAG, `VPN网络清理确认: VPN bearer仍存在(${i + 1}/${maxRetries})，等待重试`);
      } catch (e) {
        LLog.warn(TAG, `VPN网络清理确认: 检查异常(${i + 1}/${maxRetries}): ${(e as BusinessError).message}`);
      }
      if (i < maxRetries - 1) {
        await new Promise<void>((resolve) => setTimeout(resolve, retryInterval));
      }
    }
    LLog.error(TAG, 'VPN网络清理确认: 重试耗尽，VPN网络未注销');
    WireGuard.event.publishVpnThrow('VPN已关闭但系统网络未完全注销，建议开关一次WiFi/飞行模式');
  }

  // ===================== 网络残留诊断与修复（设置页「修复网络」按钮） =====================

  /**
   * 诊断VPN网络残留（只读，结果由refreshNetworkDiagnosis写入全局状态）
   *
   * 残留判定=默认网络仍挂VPN bearer（系统未注销VPN网络）。
   * 不比对DNS列表：用户配置的VPN DNS常与物理网络DNS重合（公共DNS/路由器DNS），
   * 交集命中不代表残留——系统DNS列表仅进detail供人工核对。
   */
  private async diagnoseNetworkResidue(): Promise<NetworkDiagnosis> {
    const result: NetworkDiagnosis = {
      residue: false, vpnMounted: false, hasNetwork: true, netType: '', detail: ''
    };
    // 1. 挂载判定：枚举系统全部网络找BEARER_VPN（不依赖默认网络切换，
    //    兼容分流配置与"VPN不接管默认网"的系统行为）
    try {
      const nets = connection.getAllNetsSync();
      for (const net of nets) {
        try {
          const cap = await connection.getNetCapabilities(net);
          if (cap.bearerTypes.includes(connection.NetBearType.BEARER_VPN)) {
            result.vpnMounted = true;
            break;
          }
        } catch (e) {
          // 单个网络查询失败忽略，继续枚举
        }
      }
    } catch (e) {
      LLog.warn(TAG, `枚举系统网络失败: ${JSON.stringify(e)}`);
    }
    // 2. 默认网络类型
    const netHandle = connection.getDefaultNetSync();
    if (netHandle.netId === 0) {
      // 无默认网络：可能正是关闭VPN后的残留坏状态
      result.residue = true;
      result.hasNetwork = false;
      result.netType = '无';
      result.detail = '无可用网络';
      return result;
    }
    try {
      const caps = await connection.getNetCapabilities(netHandle);
      result.netType = caps.bearerTypes.includes(connection.NetBearType.BEARER_WIFI) ? 'WiFi'
        : caps.bearerTypes.includes(connection.NetBearType.BEARER_CELLULAR) ? '移动数据'
          : caps.bearerTypes.includes(connection.NetBearType.BEARER_ETHERNET) ? '以太网' : '其他网络';
    } catch (e) {
      result.netType = '未知';
    }
    result.residue = result.vpnMounted
      && !WireGuard.config.status.getConfig().isSwitchOpen;   // 意图已关仍挂载=残留
    result.detail = `VPN网络=${result.vpnMounted ? '挂载' : '未挂载'}, 默认网络=${result.netType}`;
    return result;
  }

  /**
   * 刷新网络残留诊断并写入全局状态（AppStorageV2，设置页小字实时展示）
   */
  async refreshNetworkDiagnosis(): Promise<void> {
    if (networkResidueState.checking) {
      return;   // 防重入
    }
    networkResidueState.checking = true;
    networkResidueState.checkedAt = Date.now();
    try {
      const d = await this.diagnoseNetworkResidue();
      networkResidueState.residue = d.residue;
      networkResidueState.vpnMounted = d.vpnMounted;
      networkResidueState.hasNetwork = d.hasNetwork;
      networkResidueState.netType = d.netType;
      networkResidueState.detail = d.detail;
    } catch (e) {
      networkResidueState.detail = `诊断异常: ${(e as Error).message}`;
    } finally {
      networkResidueState.checking = false;
    }
  }

  /**
   * 修复网络残留（设置页「修复网络」按钮）：诊断 → 尽力修复 → 复检 → 指引
   *
   * 主进程无写系统DNS的API，能做的修复动作：
   * 1. VEA存活 → 重发STOP触发destroy重试（shutdown序列见VpnSessionManager.stop）；
   * 2. reportNetConnected(物理网络)——系统提供的唯一"通知网络刷新"入口；
   * 3. 复检×2，仍残留返回'manual'（UI指引开关WiFi/飞行模式，替代重启手机）。
   *
   * @returns 'clean'=无残留 | 'vpn-on'=VPN运行中无需修复 | 'repaired'=已修复 | 'manual'=需手动干预
   */
  async repairNetworkResidue(): Promise<string> {
    if (WireGuard.config.status.getConfig().isSwitchOpen) {
      LLog.info(TAG, '网络修复: VPN运行中，网络经隧道转发属正常，无需修复');
      return 'vpn-on';
    }
    await this.refreshNetworkDiagnosis();
    if (!networkResidueState.residue) {
      return 'clean';
    }
    LLog.warn(TAG, `网络修复: 检测到残留(${networkResidueState.detail})，尝试修复`);
    // 1. VEA存活 → 重发STOP触发destroy重试
    try {
      if (await WireGuard.tools.isVpnExtensionRunning()) {
        WireGuard.event.publishVpnConfigRequest({ action: VpnConfigAction.STOP });
      }
    } catch (e) {
      LLog.warn(TAG, `网络修复: 触发VEA销毁失败: ${(e as Error).message}`);
    }
    // 2. 通知系统物理网络可用，促使刷新默认网/解析配置
    try {
      const netHandle = connection.getDefaultNetSync();
      if (netHandle.netId !== 0) {
        await connection.reportNetConnected(netHandle);
      }
    } catch (e) {
      LLog.warn(TAG, `网络修复: reportNetConnected失败: ${(e as Error).message}`);
    }
    // 3. 复检×2（2s/3s间隔，给系统刷新时间）
    await new Promise<void>((resolve) => setTimeout(resolve, 2000));
    await this.refreshNetworkDiagnosis();
    if (!networkResidueState.residue) {
      return 'repaired';
    }
    await new Promise<void>((resolve) => setTimeout(resolve, 3000));
    await this.refreshNetworkDiagnosis();
    if (!networkResidueState.residue) {
      return 'repaired';
    }
    LLog.error(TAG, `网络修复: 复检仍残留(${networkResidueState.detail})`);
    return 'manual';
  }
}

/**
 * VPN保活管理器全局单例
 *
 * 通过wg_tunnel导出，UIAbility（如EntryAbility）import后调用attach/detach即可接入保活。
 */
export const vpnKeepAliveManager: VpnKeepAliveManager = new VpnKeepAliveManager();
