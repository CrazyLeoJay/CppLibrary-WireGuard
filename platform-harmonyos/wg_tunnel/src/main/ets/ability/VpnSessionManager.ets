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
 * VPN会话管理器（VEA进程内）
 *
 * 【架构定位】按"稳定性完全由C层实现"的分层原则，本类只做VEA侧的会话编排：
 * - START/SWITCH/STOP/RESTART 四类指令的执行（启停连接、准备配置、清理状态）
 * - 消费C层上报的SOCKET_ERROR事件 → 连续异常才整体重建（维护异常）
 * - 网络变化监听：域名端点重解析热切换 / 重新握手（网络调整，socket不变）
 * - 进程冻结恢复检测 → 换socket（同端口）并重新握手（唯一换socket的场景）
 * - 本端端口记录：非手动重建/进程重启沿用首次连接端口（端口稳定）
 * - 流日志观测转发给主进程
 * 握手维护、判死重握手、socket自愈、keepalive、密钥轮换等连接稳定性完全由C层心跳线程负责。
 *
 * @author leojay`fu
 */
import { vpnExtension } from '@kit.NetworkKit';
import { connection } from '@kit.NetworkKit';
import { systemDateTime } from '@kit.BasicServicesKit';
import { BusinessError } from '@kit.BasicServicesKit';
import { LLog } from '../tools/LLog';
import { WireGuard } from '../model/WGHelper';
import { WGDeviceConfig, WGDBConf } from '../model/entity/WGConfigEntity';
import { VpnConnHelper, makeWGConf2VpnStartConfig } from '../model/WGConnect';
import { StreamDirection, MessageType } from '../../../../Index';
import { StreamLogMessage } from '../model/entity/napi_entity';
import WGTools from '../model/WGTools';
import { VPNChangeHelperV2 } from './VPNChangeHelperV2';
import { VpnPortStore } from '../model/VpnPortStore';
import {
  buildPortFallbackMessage, isValidPort, resolveListenPort, shouldRecordPort
} from '../model/ListenPortPolicy';
import { isResumeStall, RESUME_TICK_MS } from '../model/ProcessResumePolicy';

const TAG = "vpn_session"

/**
 * 链路异常整体重建阈值：连续SOCKET_ERROR达到该次数（期间无成功入站）才升级整体重建
 * 期间不换socket：握手失联由C层在原socket上重新握手（不再走这里），这里的异常
 * （切网瞬断的发送失败/读线程自愈耗尽等）先交给C层心跳自愈
 */
const LINK_FAIL_RESTART_LIMIT = 3;

export class VpnSessionManager {
  private vpnConnection?: VpnConnHelper;
  private currentConfig?: WGDeviceConfig;
  private currentDbConf?: WGDBConf;
  private currentConfigId?: number;
  private hasDomainEndpoint: boolean = false;
  private isReconnecting: boolean = false;
  /** 重建（restart）全流程进行中：期间SOCKET_ERROR触发的重复重建直接忽略 */
  private isRestarting: boolean = false;
  /** 上次恢复动作（漫游/重建）发起时刻：SOCKET_ERROR触发的冷却窗口，防竞态churn */
  private lastRestartAt: number = 0;
  /** 链路连续异常计数（SOCKET_ERROR递增，成功入站/建链成功清零）：分级恢复用 */
  private linkFailCount: number = 0;
  /** 网络事件去抖定时器：WiFi开关抖动期系统连发netAvailable/propertiesChange，
   *  合并窗口内只处理最后一次（每次完整DNS重解析会阻塞主线程~2s并放大事件风暴） */
  private netChangeDebounceTimer?: number;
  /** SOCKET_ERROR 的 CommonEvent 发布限流时刻：冷却内不重复publish（CES风暴被系统击杀教训） */
  private lastSocketErrorPublishAt: number = 0;
  private netConnection?: connection.NetConnection;
  /** 网络监听注册时刻：register后系统会立即回调当前网络（netAvailable/propertiesChange基线回调），
   *  非真实网络变化——窗口期内拒绝触发重建/漫游，避免刚建好的隧道立刻被拆建 */
  private netWatchRegisteredAt: number = 0;
  /** 关闭收尾进行中：拒绝关闭期间的建连/重连（防"STOP前已在途的异步操作"恢复后幽灵建连；随进程关闭作废） */
  private isStopping: boolean = false;
  /** VEA上下文：创建VpnConnection用 */
  private context?: vpnExtension.VpnExtensionContext;
  /** 进程关闭请求回调：VEA广播serviceStopped（明确回复），主进程收到后关闭进程（进程关闭权在主进程） */
  private onRequestProcessClose: () => void;
  /** 本端端口记录：非手动重建/进程重启沿用首次连接端口（用户手动开启时由主进程标记freshPort重置） */
  private portStore: VpnPortStore = new VpnPortStore();
  /** 冻结恢复检测：定时tick + 开机时间，相邻tick间跳变达到阈值=进程停摆后恢复 */
  private resumeTickTimer?: number;
  private lastResumeTickUptime?: number;
  /** 轻量恢复动作（切网后握手/冻结恢复换fd）串行链：后到者排队，不丢动作也不并发操作socket */
  private lightRecoveryChain: Promise<void> = Promise.resolve();

  constructor(onRequestProcessClose: () => void) {
    this.onRequestProcessClose = onRequestProcessClose;
  }

  setContext(context: vpnExtension.VpnExtensionContext): void {
    this.context = context;
    this.portStore.init(context);
  }

  /** 当前运行的设备配置（主进程状态查询回复时携带connectedIps用） */
  getCurrentConfig(): WGDeviceConfig | undefined {
    return this.currentConfig;
  }

  /** 是否已有活动配置（配置请求轮询据此停止） */
  hasActiveConfig(): boolean {
    return this.currentConfig != undefined;
  }

  /** 销毁：注销网络监听并停掉残留连接（onDestroy路径，尽力而为） */
  async shutdown(): Promise<void> {
    this.clearNetworkDebounce();
    this.stopResumeWatch();
    this.unregisterNetConnection();
    if (this.vpnConnection != undefined) {
      try {
        await this.vpnConnection.stopServer();
        LLog.info(TAG, "shutdown: 停止VPN成功");
      } catch (err) {
        LLog.error(TAG, `shutdown: 停止VPN异常: ${JSON.stringify(err)}`);
      }
      this.vpnConnection = undefined;
    } else {
      LLog.info(TAG, "shutdown: vpnConnection已为空，跳过stopServer");
    }
  }

  /**
   * START：首次启动VPN连接
   *
   * @param freshPort 用户手动开启：清除该配置的端口记录，重新取首次连接端口。
   *                  系统自动恢复（VEA进程被重启后的重建）不置真，沿用已记录端口
   */
  start(configId: number, wgDbConf: WGDBConf, freshPort: boolean = false): void {
    this.currentConfigId = configId;
    this.currentDbConf = wgDbConf;
    this.resolveAndStartVpn(configId, wgDbConf, true, freshPort);
  }

  /**
   * STOP：停止VPN服务（用户关闭 → shutdown路径，进程由主进程关闭）
   *
   * 严格按序（ability层已先行注销CommonEvent指令订阅，状态机"聋掉"）：
   * 1. 注销网络监听（本层）；
   * 2. stopServer：destroy注销系统VPN配置（路由+DNS，重试预算内完成，耗尽广播残留提示）
   *    → 停止VPN服务（client.close）；
   * 3. 广播 VPN_SERVICE_STOPPED（明确回复：网络已拆干净）。
   * 本进程不再自我关闭——进程关闭权在主进程（收到VPN_SERVICE_STOPPED后
   * stopVpnExtensionAbility）。
   */
  async stop(): Promise<void> {
    LLog.info(TAG, '停止VPN服务(shutdown路径)');
    this.isStopping = true; // 关闭收尾开始：期间的建连/重连请求一律拒绝

    // 0. 清掉待处理的网络变化去抖与冻结恢复检测（会话终止，不再需要）
    this.clearNetworkDebounce();
    this.stopResumeWatch();

    // 1. 注销本层网络监听
    this.unregisterNetConnection();

    // 2. destroy（重试预算，耗尽广播残留提示）→ 停止VPN服务
    if (this.vpnConnection != undefined) {
      try {
        await this.vpnConnection.stopServer();
        LLog.info(TAG, 'stop: VPN网络已注销、VPN服务已停止');
      } catch (e) {
        LLog.error(TAG, `stop: destroy预算耗尽，VPN网络/DNS可能残留: ${JSON.stringify(e)}`);
        VPNChangeHelperV2.startVpnThrow('VPN已关闭但系统DNS可能残留，建议开关一次WiFi/飞行模式');
      }
      this.vpnConnection = undefined;
    } else {
      LLog.info(TAG, 'stop: vpnConnection已为空，跳过stopServer');
    }

    this.currentConfig = undefined;
    this.hasDomainEndpoint = false;
    this.isReconnecting = false;

    WireGuard.config.status.vpnStop();

    // 3. 广播明确回复（主进程收到后 stopVpnExtensionAbility 关闭VEA进程）
    VPNChangeHelperV2.serviceStopped();
  }

  /**
   * SWITCH：切换到新配置（先准备新配置，成功后才停旧连接）
   *
   * @param freshPort 用户手动切换/保存运行中的配置：清除新配置的端口记录，重新取首次连接端口
   */
  async switchTo(configId: number, wgDbConf: WGDBConf, freshPort: boolean = false): Promise<void> {
    LLog.info(TAG, `切换VPN配置: configId=${configId}`);
    if (freshPort) {
      this.portStore.clear(configId);
    }

    // 1. 先解析并准备新配置（DNS解析等），此期间旧连接保持可用（减少中断窗口）
    let newConfig: WGDeviceConfig | undefined;
    for (let attempt = 1; attempt <= 2; attempt++) {
      try {
        newConfig = await makeWGConf2VpnStartConfig(wgDbConf);
        break;
      } catch (e) {
        LLog.warn(TAG, `切换配置准备第${attempt}次失败: ${JSON.stringify(e)}`);
        if (attempt < 2) {
          await new Promise<void>((resolve) => setTimeout(resolve, 1500));
        }
      }
    }
    if (newConfig == undefined) {
      // 切换失败：用户意图是新配置，不回退旧配置——停掉当前连接并上报错误
      LLog.error(TAG, '切换配置准备失败，停止当前连接并上报错误');
      try {
        await this.vpnConnection?.stopServer();
      } catch (e) {
        LLog.error(TAG, `停止旧VPN连接异常: ${JSON.stringify(e)}`);
      }
      this.vpnConnection = undefined;
      this.unregisterNetConnection();
      this.currentConfig = undefined;
      this.hasDomainEndpoint = false;
      this.isReconnecting = false;
      VPNChangeHelperV2.startVpnThrow('切换配置失败：新配置准备(含DNS解析)失败');
      return;
    }

    // 2. 新配置已就绪，此时才停止旧连接
    try {
      await this.vpnConnection?.stopServer();
    } catch (e) {
      LLog.error(TAG, `停止旧VPN连接异常: ${JSON.stringify(e)}`);
    }
    this.vpnConnection = undefined;
    this.unregisterNetConnection();

    // 3. 更新配置并启动新连接。启动失败直接上报THROW（主进程回滚开关并Toast提示）；
    //    VEA进程保持存活（允许关闭但保留可加速用户下次启动重试）
    this.currentConfigId = configId;
    this.currentDbConf = wgDbConf;
    this.currentConfig = undefined;
    this.isReconnecting = false;
    const started = await this.startVpnInternal(configId, newConfig, false);
    if (started) {
      LLog.info(TAG, this.hasDomainEndpoint ? "域名配置" : "非域名配置")
      this.registerNetConnection();
    } else {
      LLog.warn(TAG, '切换后新配置启动失败，已上报错误，VEA保持存活等待用户重试');
    }
  }

  /** RESTART：重启当前配置（DNS重解析/网络调整重建） */
  async restart(configId?: number): Promise<void> {
    LLog.info(TAG, `重启VPN配置: configId=${configId ?? this.currentConfigId}`);

    if (configId != undefined) {
      this.currentConfigId = configId;
    }

    if (!this.currentDbConf || this.currentConfigId == undefined) {
      LLog.warn(TAG, '无缓存配置，无法重启');
      return;
    }
    if (this.isStopping) {
      LLog.warn(TAG, '关闭收尾中，拒绝重启');
      return;
    }
    if (this.isRestarting) {
      LLog.warn(TAG, '重建进行中，跳过重复重启');
      return;
    }
    this.isRestarting = true;
    this.lastRestartAt = Date.now();
    const restartConfigId = this.currentConfigId;
    try {
      // 1. 先备后拆：配置准备（含DNS解析重试）完成前不拆现有系统VPN——
      //    断网/网络切换瞬断期DNS失败时保持现状（旧实现先拆VPN再备配置，
      //    准备失败即留下"系统VPN已关但开关/服务仍在跑"的死窗），
      //    网络恢复事件(netAvailable)与健康守护轮询都会再触发重建
      const dbConf = this.currentDbConf;
      let newConfig: WGDeviceConfig | undefined;
      for (let attempt = 1; attempt <= 3; attempt++) {
        try {
          newConfig = await makeWGConf2VpnStartConfig(dbConf);
          break;
        } catch (e) {
          LLog.warn(TAG, `重启配置准备第${attempt}次失败: ${JSON.stringify(e)}`);
          if (attempt < 3) {
            await new Promise<void>((resolve) => setTimeout(resolve, 2000));
          }
        }
      }
      if (newConfig == undefined) {
        LLog.warn(TAG, '重启配置准备重试耗尽，保持现有隧道等待网络恢复/健康守护再试');
        return;
      }

      // 2. 拆旧（准备成功后才拆，无隧道窗口压到最小）
      try {
        await this.vpnConnection?.stopServer();
      } catch (e) {
        LLog.error(TAG, `停止旧VPN连接异常: ${JSON.stringify(e)}`);
      }
      this.vpnConnection = undefined;
      this.currentConfig = newConfig;
      this.hasDomainEndpoint = this.checkHasDomainEndpoint(dbConf);
      this.isReconnecting = false;

      // 3. 建新：失败按退避本地重试（网络切换竞态窗口通常秒级），不再一次失败即
      //    idle等主进程慢轮询兜底；重试期间关闭收尾或配置被切换则立即中止
      const backoffMs: number[] = [5000, 10000, 15000, 30000];
      for (let attempt = 0; attempt <= backoffMs.length; attempt++) {
        if (this.isStopping || this.currentConfigId !== restartConfigId) {
          LLog.info(TAG, '重建中止：关闭收尾或配置已切换');
          return;
        }
        // reportFailure=false：后台自动恢复的单次启动失败不广播THROW（不拉掉用户开关），
        // 主进程健康守护/看门狗兜底继续重试
        const started = await this.startVpnInternal(restartConfigId, newConfig, false, false);
        if (started) {
          // 重连后握手维护由C层心跳线程接管；重新注册网络监听
          LLog.info(TAG, this.hasDomainEndpoint ? "域名配置" : "非域名配置")
          this.linkFailCount = 0;
          this.registerNetConnection();
          return;
        }
        if (attempt < backoffMs.length) {
          LLog.warn(TAG, `重建失败，${backoffMs[attempt] / 1000}s后退避重试（${attempt + 1}/${backoffMs.length}）`);
          await new Promise<void>((resolve) => setTimeout(resolve, backoffMs[attempt]));
        }
      }
      LLog.error(TAG, '重建退避重试耗尽，交由主进程健康守护继续恢复');
    } finally {
      this.isRestarting = false;
    }
  }

  /** 主进程重连请求（健康守护判定隧道失效后触发） */
  onReconnectRequest(): void {
    LLog.info(TAG, '收到主进程重连请求');
    if (this.isStopping) {
      LLog.warn(TAG, '关闭收尾中，拒绝重连请求');
      return;
    }
    if (this.vpnConnection == undefined) {
      LLog.warn(TAG, 'vpnConnection为空，无法重连');
      return;
    }
    if (this.isReconnecting) {
      LLog.warn(TAG, '正在重连中，跳过重复重连请求');
      return;
    }
    this.restart();
  }

  // ===== 启动 =====

  private async resolveAndStartVpn(id: number, wgDbConf: WGDBConf,
    terminateOnFailure: boolean = true, freshPort: boolean = false): Promise<boolean> {
    try {
      if (freshPort) {
        // 用户手动开启：端口记录随之作废，本次连接重新取首次连接端口
        this.portStore.clear(id);
      }
      const config = await makeWGConf2VpnStartConfig(wgDbConf);
      this.currentConfig = config;
      this.hasDomainEndpoint = this.checkHasDomainEndpoint(wgDbConf);
      const started = await this.startVpnInternal(id, config, terminateOnFailure);
      if (started) {
        // 统一注册网络变化监听：网络变化后域名端点重解析并热切换端点，
        // IP端点直接重新握手（socket不变，本端端口保持稳定）
        LLog.info(TAG, this.hasDomainEndpoint ? "域名配置" : "非域名配置")
        this.registerNetConnection();
      }
      return started;
    } catch (e) {
      LLog.error(TAG, `DNS解析或VPN启动失败: ${JSON.stringify(e)}`);
      VPNChangeHelperV2.startVpnThrow(`${e instanceof Error ? e.message : String(e)}`);
      if (terminateOnFailure) {
        this.onRequestProcessClose();
      }
      return false;
    }
  }

  /**
   * 启动VPN连接
   *
   * @param terminateOnFailure 启动失败是否终止VEA进程（切换/重启路径传false保活VEA）
   * @param reportFailure 失败是否广播THROW（后台自动恢复路径传false，避免拉掉用户开关）
   */
  private async startVpnInternal(id: number, config: WGDeviceConfig, terminateOnFailure: boolean = true,
    reportFailure: boolean = true): Promise<boolean> {
    if (this.isStopping) {
      // 关闭收尾期间拒绝建连（防"STOP前已在途的异步操作"恢复后幽灵建连）
      LLog.warn(TAG, '关闭收尾中，拒绝建连');
      return false;
    }
    LLog.debug(TAG, `开启配置:${JSON.stringify(config)}`);
    // 端口稳定：非手动重建沿用已记录的首次连接端口；没有记录（用户手动开启/首次连接）
    // 才用配置的监听端口，都没有则由系统分配并记为首次连接端口
    const recorded: number | undefined = this.portStore.get(id);
    const requested: number | undefined = resolveListenPort(recorded, config.device.listenerPort);
    config.device.listenerPort = requested;
    LLog.info(TAG, `监听端口策略: recorded=${recorded ?? '无'} requested=${requested ?? '系统分配'}`);
    this.vpnConnection = new VpnConnHelper(vpnExtension.createVpnConnection(this.context), config)
      .setStreamListener((msg) => {
        this.onStreamMessage(msg);
      });

    try {
      await this.vpnConnection.startServer()
      VPNChangeHelperV2.startVpn(id, config);
      this.startResumeWatch();
      // 建链成功后记录实际端口（请求的端口被占用时C层已切换，以实际为准）；记录失败不影响连接
      await this.recordLocalPort(id, recorded, requested);
      return true;
    } catch (e) {
      const err = e as BusinessError;
      LLog.error(TAG, `VPN Error (${err.code}): ${err.message}`);
      // 尽力清理启动失败的半成品连接（TUN/socket），避免残留
      try {
        await this.vpnConnection?.stopServer();
      } catch (stopErr) {
        LLog.warn(TAG, `清理启动失败连接异常: ${JSON.stringify(stopErr)}`);
      }
      this.vpnConnection = undefined;
      if (reportFailure) {
        VPNChangeHelperV2.startVpnThrow(err.message);
      }
      if (terminateOnFailure) {
        this.onRequestProcessClose();
      }
      return false;
    }
  }

  /**
   * 建链成功后记录实际的本端端口
   *
   * 请求的端口被占用时C层会退让到系统分配的端口，此时实际端口≠请求端口：改记录并提示用户。
   * 请求端口为空（系统分配）时只是首次记录，不提示。
   */
  private async recordLocalPort(id: number, recorded: number | undefined, requested: number | undefined): Promise<void> {
    if (this.vpnConnection == undefined) {
      return;
    }
    try {
      const actual = await this.vpnConnection.getLocalPort();
      if (!isValidPort(actual)) {
        LLog.warn(TAG, `未取得本端端口，跳过记录: ${actual}`);
        return;
      }
      if (shouldRecordPort(recorded, actual)) {
        this.portStore.set(id, actual);
        LLog.info(TAG, `本端端口记录: configId=${id} port=${actual}`);
      }
      const message = buildPortFallbackMessage(requested, actual);
      if (message.length > 0) {
        LLog.warn(TAG, message);
        WireGuard.event.publishVpnThrow({ type: 'port_fallback', message: message });
      }
    } catch (e) {
      LLog.warn(TAG, `记录本端端口失败（不影响连接）: ${JSON.stringify(e)}`);
    }
  }

  // ===== 进程冻结恢复检测 =====

  /** 启动冻结恢复检测（建链成功后调用，重新启动时基线重置） */
  private startResumeWatch(): void {
    this.stopResumeWatch();
    this.lastResumeTickUptime = undefined;
    this.resumeTickTimer = setInterval(() => {
      this.onResumeTick();
    }, RESUME_TICK_MS);
  }

  private stopResumeWatch(): void {
    if (this.resumeTickTimer != undefined) {
      clearInterval(this.resumeTickTimer);
      this.resumeTickTimer = undefined;
    }
    this.lastResumeTickUptime = undefined;
  }

  private onResumeTick(): void {
    let uptime: number;
    try {
      // 开机时间（含深度睡眠）：单调递增，不受系统时间调整影响
      uptime = systemDateTime.getUptime(systemDateTime.TimeType.STARTUP);
    } catch (e) {
      return;
    }
    const prev: number | undefined = this.lastResumeTickUptime;
    this.lastResumeTickUptime = uptime;
    if (!isResumeStall(prev, uptime)) {
      return;
    }
    LLog.warn(TAG, `检测到进程停摆${Math.round((uptime - (prev ?? uptime)) / 1000)}s后恢复，换socket并重新握手`);
    this.runLightRecovery(() => this.onProcessResumed());
  }

  /**
   * 进程冻结恢复：唯一需要换socket的场景
   * 冻结期间旧fd的网络路径可能已失效——换fd（绑定到已记录端口，端口不变）→
   * 等protect完成 → 全部Peer强制握手
   */
  private async onProcessResumed(): Promise<void> {
    if (this.isStopping || this.isRestarting || this.vpnConnection == undefined) {
      LLog.info(TAG, '进程冻结恢复：会话未就绪或正在重建，跳过换socket');
      return;
    }
    this.isReconnecting = true;
    this.lastRestartAt = Date.now();
    LLog.info(TAG, '进程冻结恢复：重建底层socket（同端口）');
    try {
      // VpnConnHelper.swapSocket内部会等待新fd的protect完成后才返回，
      // 不存在"新fd未保护先发包"的路由回环窗口
      await this.vpnConnection.swapSocket();
      await this.vpnConnection.handshakeAll();
      LLog.info(TAG, '进程冻结恢复：换socket并重新握手完成');
    } catch (e) {
      LLog.warn(TAG, `冻结恢复换socket失败，转整体重建: ${JSON.stringify(e)}`);
      await this.restart(this.currentConfigId);
    } finally {
      this.isReconnecting = false;
    }
  }

  /**
   * 串行执行轻量恢复动作（切网后握手 / 冻结恢复换fd）
   * 两路触发源可能同时到达（恢复后系统常紧接着派发网络变化事件），
   * 排队执行保证动作不丢、也不并发操作socket
   */
  private runLightRecovery(task: () => Promise<void>): void {
    this.lightRecoveryChain = this.lightRecoveryChain
      .then(task)
      .catch((e: BusinessError): void => {
        LLog.warn(TAG, `轻量恢复动作异常: ${JSON.stringify(e)}`);
      });
  }

  /** 取当前连接；为空抛错由调用方转整体重建 */
  private requireVpnConnection(): VpnConnHelper {
    if (this.vpnConnection == undefined) {
      throw new Error('vpnConnection为空');
    }
    return this.vpnConnection;
  }

  // ===== 流日志观测与异常消费 =====

  /**
   * C层流日志消费（观测转发 + 维护异常）
   *
   * - SOCKET_ERROR（C层链路故障上报：连续发送失败/读线程自愈耗尽等）：
   *   连续达到阈值才整体重建，同时转发主进程作为外发活动信号。
   *   握手失联判死不再走这里——C层直接在原socket上重新握手
   * - 其余流日志：仅转发主进程（观测）
   *
   * 恢复过程不换socket：本端端口保持稳定，对端凭原端点可被动发起握手
   */
  private onStreamMessage(msg: StreamLogMessage): void {
    const direction = msg.direction == StreamDirection.RECEIVE ? "接收" : "发送";
    const mtype: string = WGTools.getMessageTypeDesc(msg.messageType);
    LLog.streamInfo(TAG,
      `Peer 数据流(index:${msg.peerIndex}/${mtype}/Result:${msg.success}) ${direction} length:${msg.sc.length}`);
    if (msg.messageType === MessageType.SOCKET_ERROR) {
      // C层维护职责：链路故障上报，分级恢复（真机实测：网络切换瞬断的
      // sendto ENETUNREACH(101) 也走这里，直接整体重建会把系统VPN拆掉）
      LLog.warn(TAG, `收到Socket链路异常事件：${msg.msg}，评估分级恢复`);
      // 发布限流（5s内不重复publish）：网络抖动期C层连续上报，逐条发
      // CommonEvent会触发CES限流（实测风暴后进程遭OnRemoteDied击杀）；
      // 首条已携带信号，后续仅本地分级处理
      if (Date.now() - this.lastSocketErrorPublishAt >= 5000) {
        this.lastSocketErrorPublishAt = Date.now();
        WireGuard.event.publishVpnStreamLogs(msg);
      }
      if (this.isReconnecting || this.isRestarting) {
        // 轻量恢复/重建已在进行，本事件多为旧链路的余波，忽略
        LLog.info(TAG, '恢复/重建进行中，忽略本次SOCKET_ERROR触发');
        return;
      }
      if (!connection.hasDefaultNetSync()) {
        // 全部网络已断（如关WiFi且无流量）：拆了也建不起来，保持现状等netAvailable恢复
        LLog.warn(TAG, '当前无默认网络，跳过恢复动作，等待网络恢复');
        return;
      }
      if (Date.now() - this.lastRestartAt < 15000) {
        // 恢复动作冷却窗口：网络切换竞态下SOCKET_ERROR可能连续到达，避免拆建churn
        LLog.info(TAG, '恢复动作冷却窗口内，跳过本次触发');
        return;
      }
      // 分级恢复（不换socket）：这里的异常（切网瞬断的发送失败、读线程自愈耗尽等）
      // 先交给C层心跳线程自愈；连续异常（连续SOCKET_ERROR且期间无成功入站）才升级整体重建
      this.linkFailCount++;
      this.lastRestartAt = Date.now();
      if (this.linkFailCount < LINK_FAIL_RESTART_LIMIT) {
        LLog.info(TAG, `链路异常第${this.linkFailCount}次，等待C层自愈（不换socket）`);
        return;
      }
      LLog.warn(TAG, `链路异常连续${this.linkFailCount}次（期间无成功入站），升级整体重建`);
      this.restart();
      return;
    }
    // 成功入站（对端真实回包）= 链路健康实锤，分级恢复计数清零
    if (msg.direction == StreamDirection.RECEIVE && msg.success) {
      this.linkFailCount = 0;
    }
    WireGuard.event.publishVpnStreamLogs(msg);
  }

  // ===== 网络监听与调整（域名端点重解析热切换 / IP端点重新握手，socket均不变） =====

  private checkHasDomainEndpoint(dbConf: WGDBConf): boolean {
    for (const peer of dbConf.conf.peers) {
      const value = peer.endpoint.ipStrOrDomain;
      if (!this.isDirectIp(value)) {
        return true;
      }
    }
    return false;
  }

  private isDirectIp(ip: string): boolean {
    const ipv4Regex = /^((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
    const ipv6Regex = /^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$/;
    return ipv4Regex.test(ip) || ipv6Regex.test(ip);
  }

  private registerNetConnection(): void {
    try {
      // 防御性注销旧监听：重启/重连路径会再次注册，防止监听器累积
      this.unregisterNetConnection();
      this.netConnection = connection.createNetConnection();
      this.netConnection.on('netAvailable', () => {
        LLog.info(TAG, "网络可用变化（去抖合并）");
        this.scheduleNetworkChanged();
      });
      this.netConnection.on('netLost', () => {
        LLog.info(TAG, "网络丢失");
      });
      this.netConnection.on('netCapabilitiesChange', (data: connection.NetCapabilityInfo) => {
        const type = this.getNetTypeDescription(data);
        LLog.info(TAG, `网络能力变化: ${type}`);
      });
      this.netConnection.on('netConnectionPropertiesChange', () => {
        LLog.info(TAG, "网络连接属性变化（去抖合并）");
        this.scheduleNetworkChanged();
      });
      // 记录注册时刻：register后系统立即回调当前网络作为基线，窗口期内不当作真实变化
      this.netWatchRegisteredAt = Date.now();
      this.netConnection.register(() => {
        LLog.info(TAG, "网络状态监听注册成功");
      });
    } catch (e) {
      LLog.error(TAG, `注册网络监听失败: ${JSON.stringify(e)}`);
    }
  }

  /**
   * 网络变化去抖（1s合并窗口）：WiFi开关抖动期系统会在数秒内连发
   * netAvailable/propertiesChange 多次，逐条处理=多次完整DNS重解析
   * （主线程getAddressesByName阻塞~2s）+多次漫游+事件风暴（实测被CES
   * 限流告警后进程遭OnRemoteDied击杀）。合并为窗口至多一次处理。
   */
  private scheduleNetworkChanged(): void {
    if (this.netChangeDebounceTimer != undefined) {
      return; // 窗口内已有待处理的网络变化，合并
    }
    this.netChangeDebounceTimer = setTimeout((): void => {
      this.netChangeDebounceTimer = undefined;
      this.onNetworkChanged();
    }, 1000);
  }

  /** 清掉待处理的网络变化去抖（仅会话终止路径调用：stop/shutdown） */
  private clearNetworkDebounce(): void {
    if (this.netChangeDebounceTimer != undefined) {
      clearTimeout(this.netChangeDebounceTimer);
      this.netChangeDebounceTimer = undefined;
    }
  }

  private getNetTypeDescription(data: connection.NetCapabilityInfo): string {
    const bearers = data.netCap.bearerTypes;
    if (bearers.includes(connection.NetBearType.BEARER_CELLULAR)) {
      return '移动数据';
    }
    if (bearers.includes(connection.NetBearType.BEARER_WIFI)) {
      return 'WiFi';
    }
    if (bearers.includes(connection.NetBearType.BEARER_ETHERNET)) {
      return '以太网';
    }
    return '未知网络';
  }

  private unregisterNetConnection(): void {
    // 注意：不清 netChangeDebounceTimer——registerNetConnection 会防御性调用本方法，
    // restart 成功后的 re-register 若清掉 pending 去抖会吞掉退避期间的网络变化，
    // 导致新隧道停留在旧端点。定时器仅在 stop/shutdown（会话终止）时显式清理。
    if (this.netConnection) {
      try {
        this.netConnection.unregister(() => {
          LLog.info(TAG, "网络状态监听注销成功");
        });
      } catch (e) {
        LLog.error(TAG, `注销网络监听失败: ${JSON.stringify(e)}`);
      }
      this.netConnection = undefined;
    }
  }

  private async onNetworkChanged(): Promise<void> {
    // 注册基线窗口：register后系统立即回调当前网络（netAvailable/propertiesChange），
    // 并非真实网络变化——此时隧道刚建好，重建/漫游纯属拆建空转（实测swapSocket竞态握手）
    if (this.netWatchRegisteredAt > 0 && (Date.now() - this.netWatchRegisteredAt) < 1500) {
      LLog.info(TAG, '网络监听注册基线回调，非真实网络变化，跳过重建');
      return;
    }
    if (this.isStopping || this.isRestarting || !this.currentDbConf
      || this.currentConfigId == undefined) {
      return;
    }
    if (!connection.hasDefaultNetSync()) {
      // 切网瞬断期：新网络还没就绪，此刻握手是徒劳包。等网络可用后的下一次回调，
      // 或C层判死（外发活跃但120s无入站）在原socket上重新握手
      LLog.info(TAG, '网络变化但当前无默认网络，跳过（等待网络可用）');
      return;
    }
    // 不换socket：本端端口保持稳定，旧socket在新网络上继续可用
    if (this.hasDomainEndpoint) {
      // 域名端点：重解析DNS，解析变了热切换端点（不拆系统VPN）
      this.runLightRecovery(() => this.onDomainNetworkChanged());
      return;
    }
    // IP端点：网络收敛后强制握手一次，让对端立刻学到新网络的源地址端口
    // （keepalive=0时否则要等有流量，对端才会更新端点）
    this.runLightRecovery(async () => {
      this.isReconnecting = true;
      try {
        LLog.info(TAG, '网络切换：重新握手（socket不变）');
        await this.requireVpnConnection().handshakeAll();
      } finally {
        this.isReconnecting = false;
      }
    });
  }

  /** 域名端点的网络变化处理：重解析DNS，解析变了热切换端点，否则只重新握手 */
  private async onDomainNetworkChanged(): Promise<void> {
    this.isReconnecting = true;
    LLog.info(TAG, "网络环境变化，开始重新解析域名");
    try {
      const newConfig = await makeWGConf2VpnStartConfig(this.currentDbConf!);
      const endpointChanged = this.checkEndpointChanged(this.currentConfig!, newConfig);
      if (!endpointChanged) {
        // 解析结果未变：端点无需动，重新握手让对端学到新网络的源地址
        LLog.info(TAG, "域名解析结果未变化，重新握手（socket不变）");
        await this.requireVpnConnection().handshakeAll();
        return;
      }
      // 解析结果已变化：热切换——逐peer更新端点（C层会话/密钥保留，TUN/路由/系统VPN
      // 不动，用户无感），每个端点更新后强制握手；热切失败才退整体重建兜底
      LLog.info(TAG, "域名解析结果已变化，热切换Peer端点");
      if (this.vpnConnection == undefined) {
        LLog.warn(TAG, 'vpnConnection为空，转整体重建');
        await this.restart(this.currentConfigId);
        return;
      }
      try {
        for (let i = 0; i < newConfig.peers.length; i++) {
          await this.vpnConnection.updatePeerEndpoint(i, newConfig.peers[i].endpoint);
        }
        this.currentConfig = newConfig;
        LLog.info(TAG, "Peer端点热切换完成，VPN未中断");
      } catch (e2) {
        LLog.warn(TAG, `端点热切换失败，退整体重建: ${JSON.stringify(e2)}`);
        await this.restart(this.currentConfigId);
      }
    } catch (e) {
      LLog.error(TAG, `网络变化重连异常: ${JSON.stringify(e)}`);
    } finally {
      this.isReconnecting = false;
    }
  }

  private checkEndpointChanged(oldConfig: WGDeviceConfig, newConfig: WGDeviceConfig): boolean {
    if (oldConfig.peers.length !== newConfig.peers.length) {
      return true;
    }
    for (let i = 0; i < oldConfig.peers.length; i++) {
      const oldPeer = oldConfig.peers[i];
      const newPeer = newConfig.peers[i];
      if (oldPeer.endpoint.address.ip !== newPeer.endpoint.address.ip ||
        oldPeer.endpoint.address.isIpv4 !== newPeer.endpoint.address.isIpv4) {
        LLog.info(TAG, `Peer[${i}] 端点变化: ${oldPeer.endpoint.address.ip} -> ${newPeer.endpoint.address.ip}`);
        return true;
      }
    }
    return false;
  }
}
