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
 *
 */
import { pasteboard } from '@kit.BasicServicesKit';
import WGConfigPreViewParams from '../entity/WGConfigPreViewParams';
import {
  LLog,
  StreamLogMessage,
  Tools,
  WGConfPeer,
  WGDBConf,
  WireGuard,
  IPAddressArea,
  getDnsMode,
  getDnsScope,
  getResolveDnsServers,
  dnsResolveByMode,
  resolveAuthoritative,
  formatDnsError,
  systemDnsResolveAll,
  wantIpv6ByMode,
  SiteUrlType,
  DnsScope
} from 'wg_tunnel';
import { vpnToggleService, vpnToggleState } from './VpnToggleService';
import { JSON } from '@kit.ArkTS';
import { AppStorageV2, UIContext } from '@kit.ArkUI';

const systemPasteboard: pasteboard.SystemPasteboard = pasteboard.getSystemPasteboard();
const TAG = "配置查看"

/** 从 AllSettled 解析结果取值：fulfilled 取 value，否则取 fallback */
function settledValue(r: PromiseSettledResult<string>, fallback: string): string {
  return r.status === 'fulfilled' ? r.value : fallback;
}

/** 从 AllSettled 解析结果取 IP 列表字符串：fulfilled 逗号连接，否则取 fallback */
function settledListValue(r: PromiseSettledResult<string[]>, fallback: string): string {
  return r.status === 'fulfilled' ? r.value.join(', ') : fallback;
}

@ObservedV2
export default class WGConfigPreViewModel {
  nav: NavPathStack = new NavPathStack();
  params?: WGConfigPreViewParams
  @Trace data?: WGDBConf
  /**
   * 用于判断当前Vpn是否运行中
   * @returns 当前Vpn是否运行中
   */
  @Trace isVpnOpen: boolean = false;
  @Trace logData: WGStreamLogsData = AppStorageV2.connect(WGStreamLogsData, () => new WGStreamLogsData())!;
  @Trace connectedIps: Record<number, string> = {}; // peerIndex -> 实际连接的IP地址
  @Trace peerDnsTestResult: string[] = []; // peerIndex -> 解析测试结果（数组整体重建触发UI刷新）
  /**
   * 是否发生为获取参数异常
   */
  @Trace isVPNNoGetParamThrow: boolean = false;

  constructor() {
    this.updateStatus();
  }

  updateStatus() {
    const state = WireGuard.config.status.getConfig();
    // 开关显示跟随"用户意图"：开关开启且意图配置ID匹配本预览配置即视为开，
    // 不受VPN启动/运行中间广播(running)影响；只有异常/用户关闭(intent回false)才关
    const switchId = state.isSwitchOpen ? state.switchConfigId : undefined;
    const id = this.params?.id;
    this.isVpnOpen = switchId != undefined && id != undefined && switchId == id;
    LLog.info(TAG, `isVpnOpen=${this.isVpnOpen} status: ${JSON.stringify(state)}`)
  }

  @Computed
  get configName(): string {
    return this.data?.name ?? "未命名"
  }

  @Computed
  get client(): WGDBConf | undefined {
    return this.data
  }

  @Computed
  get peers(): WGConfPeer[] {
    return this.data?.conf.peers ?? []
  }

  @Computed
  get getWlanIp(): string {
    // ipAreas 数组优先（v4/v6 双栈），旧配置回退单 ipArea；剥方括号兼容历史导入数据
    const areas = Tools.getIpAreas(this.data?.conf.inter);
    if (areas.length === 0) {
      return "(未定义)";
    }
    return areas.map((it: IPAddressArea) => {
      const ip = Tools.stripBrackets(it.address.ip);
      return (it.cidr != undefined && it.cidr >= 0) ? `${ip}/${it.cidr}` : ip;
    }).join(", ");
  }

  get dns(): string {
    return this.data?.conf.inter.dns?.map((it) => Tools.stripBrackets(it.ip)).join(", ") ?? "(未定义)"
  }

  async loadData(params: WGConfigPreViewParams) {
    this.params = params;
    this.data = WireGuard.helper.config.getConfigForId(params.id)
    LLog.info(TAG, `data ${JSON.stringify(this.data)}`);
  }

  async updateData() {
    if (this.params) {
      await this.loadData(this.params);
      // 保存后自动热切换（保留）：接入单飞行槽，链内校验运行意图=本配置才发SWITCH；
      // 两页面并发时后到意图生效，本任务若id不匹配自动作废
      if (this.data) {
        await vpnToggleService.requestConfigReloadSwitch(this.params.id, this.data);
      }
    } else {
      LLog.info(TAG, "没有获取到当前配置ID")
    }
  }

  async copy44KeyToSystem(context: UIContext, content: string) {
    if (!Tools.is44Key(content)) {
      return;
    }
    let pasteData = pasteboard.createData(pasteboard.MIMETYPE_TEXT_PLAIN, content);
    try {
      await systemPasteboard.setData(pasteData);
      LLog.info(TAG, "将公钥复制进入系统剪贴板")
      context.getPromptAction().showToast({
        message: "已复制",
      })
    } catch (error) {
      LLog.info(TAG, `将公钥复制进入系统剪贴板 异常！！！！：${error}`)
    }
  }

  isSwitchClick: boolean = false;
  @Trace isSwitchEnable: boolean = true;

  /** 事务进行中的状态文案（开启中/关闭中/切换中），idle时undefined */
  get busyText(): string | undefined {
    const p = vpnToggleState.phase;
    if (p === 'idle') {
      return undefined;
    }
    return p === 'starting' ? '开启中' : p === 'stopping' ? '关闭中' : '切换中';
  }

  /**
   * 预览页开关点击处理（第一道闸门：isSwitchClick 手势守卫——仅真实点击进入，
   * 程序性赋值引发的 onChange 因标记 false 空跑返回；主界面被动刷新亦不触发本方法）
   *
   * 与主界面共用 vpnToggleService：意图先行 → updateStatus 刷显示（纯显示写入）→
   * 单飞行槽内 id 校验后执行，只有目标任务执行。
   */
  onSwitchChange(context: UIContext, isOn: boolean) {
    this.isSwitchEnable = false
    if (this.isSwitchClick) {
      this.isSwitchClick = false
      // 当点击启动按钮时，需要设置异常标记为false
      this.isVPNNoGetParamThrow = false;
      const id = this.params?.id;
      const config = this.data;
      if (id == undefined || config == undefined) {
        this.isSwitchEnable = true
        return;
      }
      vpnToggleService.requestVpnToggle(context, id, isOn, config,
        () => {
          this.updateStatus();
        },
        () => {
          this.isSwitchEnable = true
        });
    } else {
      this.isSwitchEnable = true
    }
  }

  setSwitchClick() {
    this.isSwitchClick = true
  }

  updateStreamParams(log: StreamLogMessage) {
    if (this.isVpnOpen) { // 如果vpn开启才需要更新，后续应该添加接口的 私钥 比对，判断日志是否为当前日志的日志。可以在注册时就指定。
      this.logData.updateLogMessage(log);
      LLog.streamInfo(TAG, `stream log: index=${log.peerIndex} receive=${log.sc.receiveTotal} send=${log.sc.sendTotal ?? 0}`)
    }
  }

  receiveData(index: number): string {
    return WireGuard.Tools.bytesToString(this.logData.getLatestLogForPeer(index)?.sc.receiveTotal ?? 0)
  }

  sendData(index: number): string {
    return WireGuard.Tools.bytesToString(this.logData.getLatestLogForPeer(index)?.sc.sendTotal ?? 0)
  }

  /**
   * 测试指定 Peer 的域名解析（只读测试，不修改配置）
   * @param context UIContext，用于 Toast 提示
   * @param index Peer 索引
   * @throws
   */
  async testPeerDnsResolve(context: UIContext, index: number) {
    const peer = this.data?.conf.peers[index];
    if (!peer) {
      return;
    }
    if (peer.endpoint.type != SiteUrlType.Domain) {
      context.getPromptAction().showToast({ message: "对端地址不是域名，无需DNS解析" });
      return;
    }
    // 三路并行：本地（系统DNS，全部记录）、权威（直接问域名的权威服务器）、
    // 采用（连接时实际使用的解析流程：填写的解析 DNS → 权威 → 系统解析，按该 Peer 的解析范围）
    const mode = getDnsMode(peer.endpoint);
    const scope = getDnsScope(peer.endpoint);
    const dnsServers = getResolveDnsServers(peer.endpoint);
    try {
      const settled = await Promise.allSettled([
        systemDnsResolveAll(peer.endpoint.ipStrOrDomain, wantIpv6ByMode(mode)),
        resolveAuthoritative(peer.endpoint.ipStrOrDomain, mode, dnsServers),
        dnsResolveByMode(peer.endpoint.ipStrOrDomain, mode, scope, dnsServers),
      ]);
      const local: string = settledListValue(settled[0], '解析失败');
      const authoritative: string = settledValue(settled[1], '解析失败');
      const adopted: string = settledValue(settled[2], '解析失败');
      // @Trace 数组需整体重建才触发 UI 刷新
      const newResult: string[] = this.peerDnsTestResult.slice();
      newResult[index] = `本地: ${local}\n权威: ${authoritative}\n采用: ${adopted}`;
      this.peerDnsTestResult = newResult;
    } catch (e) {
      const err = e instanceof Error ? e : new Error(String(e));
      const newResult: string[] = this.peerDnsTestResult.slice();
      newResult[index] = formatDnsError(err);
      this.peerDnsTestResult = newResult;
    }
  }

  updateLogViewData(log: StreamLogMessage, sortAes: boolean) {
    if (sortAes) {
      this.logData.logs.push(log);
    } else {
      this.logData.logs.unshift(log);
    }
  }
}


@ObservedV2
export class WGStreamLogsData {
  @Trace logs: StreamLogMessage[] = []
  @Trace lastLogForMap: Map<number, StreamLogMessage> = new Map(); // // 上一条日志，一直表示最新,不过需要根据peer区分

  updateLogMessage(log: StreamLogMessage) {
    this.lastLogForMap.set(log.peerIndex, log)
  }

  getLatestLogForPeer(index: number): StreamLogMessage | undefined {
    return this.lastLogForMap.get(index)
  }

  clear() {
    this.logs = [];
    this.lastLogForMap.clear();
  }
}

export interface IconBtnParam {
  tag: string
  res: Resource
}

@ObservedV2
export class IconSwitchBtnParam {
  @Trace on: boolean = false // 按钮是否开启
  onParam: IconBtnParam
  offParam: IconBtnParam
  onChange?: (on: boolean) => void

  constructor(on: boolean, onParam: IconBtnParam, offParam: IconBtnParam, onChange?: (on: boolean) => void) {
    this.on = on
    this.onParam = onParam
    this.offParam = offParam
    this.onChange = onChange
  }

  @Computed
  get param(): IconBtnParam {
    if (this.on) {
      return this.onParam
    } else {
      return this.offParam;
    }
  }

  @Monitor('on')
  changeListener() {
    this.onChange?.(this.on)
  }
}
