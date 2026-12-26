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
import { WireGuard } from 'wg_tunnel/src/main/ets/model/WGHelper';
import { AppStrings } from '../utils/AppStrings';
import { LLog } from 'wg_tunnel/src/main/ets/tools/LLog';
import { ClipboardParser } from 'wg_tunnel/src/main/ets/model/ClipboardParser';
import { pasteboard } from '@kit.BasicServicesKit';
import { requestClipboardReadPermission } from '../model/ClipboardPermission';
import PeerEditConfig from 'wg_tunnel/src/main/ets/model/entity/PeerEditConfig';
import ClientEditConfig from 'wg_tunnel/src/main/ets/model/entity/ClientEditConfig';
import Tools from 'wg_tunnel/src/main/ets/tools/tools';
import WGAppException from 'wg_tunnel/src/main/ets/error/WGAppException';
import { IPAddress, IPAddressArea, SiteUrlType, WGConfPeer, WGDBConf, getDnsMode, getDnsScope, ResolveDnsEntry, ResolveDnsEntryType, classifyResolveDnsServers, invalidResolveDnsMessage, AppFilterMode, AppFilterItem, AppFilterMeta, resolveAppFilterMode, WGSettingsPrefs } from 'wg_tunnel';
import WGEditConfigParams from '../entity/WGEditConfigParams';

const systemPasteboard: pasteboard.SystemPasteboard = pasteboard.getSystemPasteboard();

const TAG = "创建VPN"

/** 过滤条目行标识自增序号（编辑页 Repeat key 用，防错删） */
let appFilterUid = 0;

function nextFilterUid(): number {
  appFilterUid += 1;
  return appFilterUid;
}

/**
 * 剪贴板状态枚举
 */
export enum ClipboardStatus {
  HAS_VALUE,     // 剪贴板有内容且可解析出包名
  NO_VALUE,      // 剪贴板为空或内容无法解析出包名
  NO_PERMISSION  // 没有剪贴板读取权限
}

/**
 * 主页数据持有
 */
@ObservedV2
export default class WGNewConfigViewModel {
  nav: NavPathStack = new NavPathStack();
  @Trace client: ClientEditConfig = new ClientEditConfig(); // 客户端配置
  @Trace peers: PeerEditConfig[] = []; // 对等端配置列表
  @Trace clipboardStatus: ClipboardStatus = ClipboardStatus.NO_VALUE; // 剪贴板状态
  @Trace clipboardBundleName: string | undefined = undefined; // 剪贴板解析出的包名
  inputRegex = new InputRegex();
  dbId?: number;
  /**
   * 记录下每次随机生成时的私钥
   * 用于检测私钥变化时，是否生成公钥进行计算
   */
  private lastPrivateKey?: string;

  constructor(nav?: NavPathStack) {
    if (nav) {
      this.nav = nav;
    }
  }

  /**
   * 切换黑/白名单页签（决定展示/编辑哪份草稿）
   * 已启用时页签即生效模式；未启用时仅切换展示，不改变启用状态
   */
  setFilterTab(mode: AppFilterMode): void {
    this.client.filterTab = mode;
    this.client.filterApps = mode === AppFilterMode.INCLUDED
      ? this.client.includedDraft : this.client.excludedDraft;
    if (this.client.filterMode !== AppFilterMode.NONE) {
      this.client.filterMode = mode;
    }
  }

  /**
   * 开关应用过滤（仅标记启用状态；配置界面常驻，未启用也可继续编辑，两份草稿照常保存）
   */
  setFilterEnabled(enabled: boolean): void {
    this.client.filterMode = enabled ? this.client.filterTab : AppFilterMode.NONE;
  }

  async initEditData(params: WGEditConfigParams) {
    LLog.info(TAG, "预填充数据")
    const config = params.config;
    this.dbId = params.id;

    this.client.deviceName = config.name
    this.client.privateKey = config.conf.inter.privateKey
    this.client.publicKey = await WireGuard.genPublicKey(config.conf.inter.privateKey);
    this.client.listenerPort = config.conf.inter.listenerPort
    // 接口地址回填：ipAreas 数组优先（v4/v6 双栈），逗号分隔；旧配置回退单 ipArea
    this.client.vpnAddress = Tools.getIpAreas(config.conf.inter)
      .map((it) => Tools.ipAreaToText(it)).join(",")
    this.client.dnsIps = config.conf.inter.dns?.map((it) => it.ip)
      .join(",")
    this.client.mtu = config.conf.inter.mtu

    // 加载应用过滤配置：黑/白名单两份草稿独立构建，互不丢弃
    const inter = config.conf.inter;
    const filterMeta = inter.appFilterMeta;
    this.client.excludedDraft = this.toFilterItems(inter.excludedApplications, filterMeta);
    this.client.includedDraft = this.toFilterItems(inter.includedApplications, filterMeta);
    this.client.filterMode = resolveAppFilterMode(
      inter.appFilterMode, inter.excludedApplications, inter.includedApplications);
    // 页签默认：已启用跟随生效模式；未启用时优先展示非空列表，其次设置页默认模式
    if (this.client.filterMode !== AppFilterMode.NONE) {
      this.client.filterTab = this.client.filterMode;
    } else if (this.client.excludedDraft.length > 0) {
      this.client.filterTab = AppFilterMode.EXCLUDED;
    } else if (this.client.includedDraft.length > 0) {
      this.client.filterTab = AppFilterMode.INCLUDED;
    } else {
      this.client.filterTab = (WGSettingsPrefs.getDefaultFilterMode() === AppFilterMode.INCLUDED)
        ? AppFilterMode.INCLUDED : AppFilterMode.EXCLUDED;
    }
    this.client.filterApps = this.client.filterTab === AppFilterMode.INCLUDED
      ? this.client.includedDraft : this.client.excludedDraft;

    this.peers = config.conf.peers.map((it) => {
      const config = new PeerEditConfig();
      config.publicKey = it.publicKey;
      config.preSharedKey = it.preSharedKey;
      config.setAddress(it.endpoint);
      config.dnsMode = getDnsMode(it.endpoint);
      config.dnsScope = getDnsScope(it.endpoint);
      config.allowedIpsInput = it.allowedIPs.map((it) => `${it.address.ip}/${it.cidr}`).join(",");
      config.keepaliveInterval = `${it.keepaliveInterval}`;
      return config;
    })
  }

  async makeKeyPair() {
    try {
      let kp = await WireGuard.makeKeyPair();
      this.client.publicKey = kp.publicKey;
      this.client.privateKey = kp.privateKey;
      this.lastPrivateKey = kp.privateKey;
      LLog.info(TAG, `生成KeyPair：\nPrivateKey:${this.client.privateKey}\nPublicKey :${this.client.publicKey}`)
    } catch (e) {
      LLog.warn(TAG, e)
    }
  }

  @Monitor("client.privateKey")
  async listenerPrivateKey() {
    // LLog.info(TAG, `${this.client.privateKey}`)
    if (this.client.privateKey) {
      try {
        if (!Tools.isBlank(this.client.privateKey) && this.client.privateKey == this.lastPrivateKey) {
          return;
        }
        if (Tools.is44Key(this.client.privateKey)) {
          let pubKey = await WireGuard.genPublicKey(this.client.privateKey);
          this.client.publicKey = pubKey;
        } else {
          this.client.publicKey = undefined;
        }
      } catch (e) {
        LLog.warn(TAG, "计算失败")
      }
    } else {
      this.client.publicKey = undefined;
    }
  }

  async copyPublicKeyToSystem(context: UIContext) {
    if (!Tools.is44Key(this.client.publicKey)) {
      return;
    }
    let pasteData = pasteboard.createData(pasteboard.MIMETYPE_TEXT_PLAIN, this.client.publicKey);
    try {
      await systemPasteboard.setData(pasteData);
      LLog.info(TAG, "将公钥复制进入系统剪贴板")
      context.getPromptAction().showToast({
        message: AppStrings.s('common_copied'),
      })
    } catch (error) {
      LLog.info(TAG, `将公钥复制进入系统剪贴板 异常！！！！：${error}`)
    }
  }

  /**
   * 复制过滤条目到系统剪贴板（格式 appName(bundleName) 或纯 bundleName）
   * 文本可被"从剪贴板获取"重新解析，便于在黑/白名单间搬运同一应用
   */
  async copyFilterApp(item: AppFilterItem, context: UIContext) {
    const bundleName = item.bundleName.trim();
    if (bundleName.length === 0) {
      return;
    }
    const text = (item.appName && item.appName.length > 0) ? `${item.appName}(${bundleName})` : bundleName;
    let pasteData = pasteboard.createData(pasteboard.MIMETYPE_TEXT_PLAIN, text);
    try {
      await systemPasteboard.setData(pasteData);
      LLog.info(TAG, "将过滤条目复制进入系统剪贴板")
      context.getPromptAction().showToast({
        message: AppStrings.s('common_copied'),
      })
    } catch (error) {
      LLog.info(TAG, `将过滤条目复制进入系统剪贴板 异常！！！！：${error}`)
    }
  }

  /**
   * 请求剪贴板读取权限（收口共享助手 ClipboardPermission，主页"从剪贴板读取"同源）
   * @returns true 如果权限已授予，false 如果权限被拒绝
   */
  private async requestClipboardPermission(context: Context): Promise<boolean> {
    return requestClipboardReadPermission(context);
  }

  /**
   * 检查剪贴板状态，更新 clipboardStatus 和 clipboardBundleName
   */
  async checkClipboard(context?: Context): Promise<void> {
    LLog.info(TAG, 'checkClipboard: checking clipboard status');
    // 如果提供了 context，先请求权限
    if (context) {
      const hasPermission = await this.requestClipboardPermission(context);
      if (!hasPermission) {
        this.clipboardStatus = ClipboardStatus.NO_PERMISSION;
        this.clipboardBundleName = undefined;
        return;
      }
    }
    try {
      const hasData = await systemPasteboard.hasData();
      if (!hasData) {
        LLog.info(TAG, 'checkClipboard: no data in clipboard');
        this.clipboardStatus = ClipboardStatus.NO_VALUE;
        this.clipboardBundleName = undefined;
        return;
      }
      const pasteData = await systemPasteboard.getData();
      const text = pasteData.getPrimaryText();
      if (!text || text.length === 0) {
        LLog.info(TAG, 'checkClipboard: clipboard data has no text');
        this.clipboardStatus = ClipboardStatus.NO_VALUE;
        this.clipboardBundleName = undefined;
        return;
      }
      const bundleName = ClipboardParser.parseBundleName(text);
      if (bundleName !== undefined && bundleName.length > 0) {
        LLog.info(TAG, `checkClipboard: parsed bundleName=${bundleName}, status=HAS_VALUE`);
        this.clipboardStatus = ClipboardStatus.HAS_VALUE;
        this.clipboardBundleName = bundleName;
      } else {
        LLog.info(TAG, 'checkClipboard: text found but no bundleName parsed, status=NO_VALUE');
        this.clipboardStatus = ClipboardStatus.NO_VALUE;
        this.clipboardBundleName = undefined;
      }
    } catch (error) {
      LLog.warn(TAG, `checkClipboard error: ${JSON.stringify(error)}`);
      this.clipboardStatus = ClipboardStatus.NO_PERMISSION;
      this.clipboardBundleName = undefined;
    }
  }

  /**
   * 从剪贴板读取内容并解析包名，添加到当前页签的过滤列表
   * @param context 宿主 Context（剪贴板权限申请）
   * @param uiContext UIContext（去重提示 Toast；缺省时静默跳过重复）
   */
  async addFromClipboard(context?: Context, uiContext?: UIContext): Promise<void> {
    LLog.info(TAG, 'addFromClipboard: reading clipboard and adding to filter');
    // 先请求权限
    if (context) {
      const hasPermission = await this.requestClipboardPermission(context);
      if (!hasPermission) {
        this.clipboardStatus = ClipboardStatus.NO_PERMISSION;
        this.clipboardBundleName = undefined;
        return;
      }
    }
    try {
      const hasData = await systemPasteboard.hasData();
      if (!hasData) {
        LLog.info(TAG, 'addFromClipboard: no data in clipboard');
        this.clipboardStatus = ClipboardStatus.NO_VALUE;
        this.clipboardBundleName = undefined;
        return;
      }
      const pasteData = await systemPasteboard.getData();
      const text = pasteData.getPrimaryText();
      if (!text || text.length === 0) {
        LLog.info(TAG, 'addFromClipboard: clipboard data has no text');
        this.clipboardStatus = ClipboardStatus.NO_VALUE;
        this.clipboardBundleName = undefined;
        return;
      }
      const bundleName = ClipboardParser.parseBundleName(text);
      if (bundleName !== undefined && bundleName.length > 0) {
        // 去重：已在当前页签列表则提示并跳过（复制按钮闭环搬运时防止误加重复）
        const duplicated = this.client.filterApps
          .some((it: AppFilterItem) => it.bundleName.trim() === bundleName);
        if (duplicated) {
          LLog.info(TAG, `addFromClipboard: bundleName=${bundleName} already in current list, skipped`);
          this.clipboardStatus = ClipboardStatus.HAS_VALUE;
          this.clipboardBundleName = bundleName;
          if (uiContext) {
            uiContext.getPromptAction().showToast({ message: AppStrings.s('editvm_dup_app') });
          }
          return;
        }
        this.client.filterApps.push({ bundleName: bundleName, isShared: false, uid: nextFilterUid() });
        LLog.info(TAG, `addFromClipboard: added bundleName=${bundleName} to filterApps`);
        this.clipboardStatus = ClipboardStatus.HAS_VALUE;
        this.clipboardBundleName = bundleName;
      } else {
        LLog.info(TAG, 'addFromClipboard: text found but no bundleName parsed');
        this.clipboardStatus = ClipboardStatus.NO_VALUE;
        this.clipboardBundleName = undefined;
      }
    } catch (error) {
      LLog.warn(TAG, `addFromClipboard error: ${JSON.stringify(error)}`);
      this.clipboardStatus = ClipboardStatus.NO_PERMISSION;
      this.clipboardBundleName = undefined;
    }
  }

  /**
   * 测试用
   * PrivateKey:CKvZGm8S0HoQUwvUIsZ8wd39Bqt/5Z5vaJNuKX4LHGI=
   * PublicKey :gN9lnPxypH67F7KystwjDdpwNsT007AV8s/MOOc0QGM=
   */
  async save(context: UIContext) {
    // LLog.info(TAG, `config: ${json.stringify(this.client)}`)
    // LLog.info(TAG, `peer: ${json.stringify(this.peers)}`)

    try {
      let db = await this.checkAndMakeDBConfig();
      LLog.info(TAG, `db Config : ${JSON.stringify(db)}`)
      if (this.dbId) {
        WireGuard.helper.config.updateConfig(this.dbId, db);
      } else {
        WireGuard.helper.config.insertNewConfig(db);
      }
      this.nav.pop({});
    } catch (e) {
      LLog.warn(TAG, e);
      if (e instanceof WGAppException) {
        try {
          context.getPromptAction()
            .showToast({
              message: e.message
            })
        } catch (e) {
          LLog.error(TAG, e)
        }
      }
    }
  }

  addNewPeer() {
    try {
      this.peers.push(new PeerEditConfig())
    } catch (error) {
      LLog.error(TAG, `添加空配置异常：${error}}`)
    }
  }

  removePeer(peer: PeerEditConfig) {
    try {
      this.peers.splice(this.peers.indexOf(peer), 1);
    } catch (error) {
      LLog.error(TAG, `移除配置异常：${error}}`)
    }
  }


  /** 将 DB 包名数组转为编辑态条目（合并元数据） */
  private toFilterItems(names?: string[], filterMeta?: Record<string, AppFilterMeta>): AppFilterItem[] {
    return (names ?? []).map((name: string): AppFilterItem => {
      const meta = filterMeta?.[name];
      return { bundleName: name, appName: meta?.appName, isShared: meta?.isShared, uid: nextFilterUid() };
    });
  }

  /** 新增一条空的过滤条目（行标识在创建时分配，保证 Repeat key 唯一稳定） */
  addFilterApp(): void {
    this.client.filterApps.push({ bundleName: '', isShared: false, uid: nextFilterUid() });
  }

  /**
   * 检查参数并且构建保存实体
   * @returns
   */
  private async checkAndMakeDBConfig(): Promise<WGDBConf> {
    if (Tools.isBlank(this.client.deviceName)) {
      throw new WGAppException(AppStrings.s('evm_name_empty'))
    }
    if (!Tools.is44Key(this.client.privateKey)) {
      throw new WGAppException(AppStrings.s('evm_privkey_bad'))
    }

    // 公钥虽然是自动生成，但这里检查一下
    if (!Tools.is44Key(this.client.publicKey)) {
      throw new WGAppException(AppStrings.s('evm_pubkey_bad'))
    }

    // 接口地址：逗号分隔多地址（v4/v6 双栈，最多各一）；旧单地址字段双写首个 IPv4 兼容旧版 App
    const ipAreas = await Tools.readIpAreaList(this.client.vpnAddress!);
    const primaryIpArea = Tools.pickPrimaryIpArea(ipAreas);

    let dns: IPAddress[] = []
    const dnsInput = this.client.dnsIps?.trim() ?? '';
    const dnsParts = dnsInput.length > 0
      ? dnsInput.split(",").map((it) => it.trim()).filter((it) => it.length > 0) : [];
    if (dnsParts.length > 0) {
      // DNS 必须是合法 IPv4/IPv6 地址（原先非法串以 isIpv4=false 静默落库）
      dns = await Promise.all(dnsParts.map(async (it) => {
        const isIpv4 = await WireGuard.Tools.isIpv4(it);
        if (!isIpv4 && !(await WireGuard.Tools.isIpv6(it))) {
          throw new WGAppException(AppStrings.f('evm_dns_bad', it));
        }
        return { ip: it, isIpv4: isIpv4 } as IPAddress
      }))
    }

    if (this.peers.length == 0) {
      throw new WGAppException(AppStrings.s('evm_need_peer'))
    }
    const dbPeers = await Promise.all(this.peers.map((it) => this.checkForPeer(it)));

    // 黑/白名单两份草稿独立序列化（互不清空，未编辑一侧原样保留），
    // 生效模式显式保存：NONE 时数组保留但 VPN 连接不启用过滤
    const excludedItems = this.client.excludedDraft
      .filter((it) => it.bundleName.trim().length > 0);
    const includedItems = this.client.includedDraft
      .filter((it) => it.bundleName.trim().length > 0);
    const excludedApplications = excludedItems.length > 0
      ? excludedItems.map((it) => it.bundleName.trim()) : undefined;
    const includedApplications = includedItems.length > 0
      ? includedItems.map((it) => it.bundleName.trim()) : undefined;
    const appFilterMeta = makeAppFilterMeta(excludedItems, includedItems);

    return {
      name: this.client.deviceName,
      conf: {
        inter: {
          privateKey: this.client.privateKey,
          ipAreas: ipAreas,
          ipArea: primaryIpArea,
          listenerPort: this.client.listenerPort,
          mtu: this.client.mtu,
          dns: dns,
          excludedApplications: excludedApplications,
          includedApplications: includedApplications,
          appFilterMode: this.client.filterMode,
          appFilterMeta: appFilterMeta,
        },
        peers: dbPeers,
      }
    } as WGDBConf;
  }

  /**
   * 读取并校验对端填写的解析 DNS：英文逗号分隔的 IPv4/IPv6 或域名
   * 域名要先经系统解析器得到地址（所以系统解析不通时用不上），界面另有提示，这里只管合不合法
   * @returns 地址列表；没有填写返回 undefined
   * @throws 有不合法的项时抛出
   */
  private async readResolveDnsServers(config: PeerEditConfig): Promise<string[] | undefined> {
    const entries: ResolveDnsEntry[] = await classifyResolveDnsServers(config.resolveDnsServers);
    for (const it of entries) {
      if (it.type === ResolveDnsEntryType.INVALID) {
        throw new WGAppException(invalidResolveDnsMessage(it.text));
      }
    }
    return entries.length > 0 ? entries.map((it) => it.text) : undefined;
  }

  private async checkForPeer(config: PeerEditConfig): Promise<WGConfPeer> {
    if (!Tools.is44Key(config.publicKey)) {
      throw new WGAppException(AppStrings.s('evm_peer_pubkey_bad'))
    }
    if (!config.address) {
      throw new WGAppException(AppStrings.s('evm_peer_endpoint_empty'))
    }
    const endpoint = await Tools.readEndpointAddress(config.address!)
    if (endpoint.type === SiteUrlType.ERROR) {
      throw new WGAppException(AppStrings.f('evm_peer_endpoint_bad', config.address))
    }
    endpoint.dnsMode = config.dnsMode;
    endpoint.dnsScope = config.dnsScope;
    endpoint.forceIpv6 = undefined;
    // 为域名填写的解析 DNS：只对域名端点保存（对端改成 IP 后输入框隐藏，残留的输入不落库）
    endpoint.resolveDnsServers = endpoint.type === SiteUrlType.Domain
      ? await this.readResolveDnsServers(config) : undefined;
    if (endpoint.port < 0 || endpoint.port > 65535) {
      throw new WGAppException(AppStrings.s('evm_port_range'))
    }

    if (config.allowedIps.length == 0) {
      throw new WGAppException(AppStrings.s('evm_need_route'))
    }

    // 路由
    const allowedIps: IPAddressArea[] = []
    for (const it of config.allowedIps!) {
      allowedIps.push(await Tools.readIpArea(it));
    }

    return {
      publicKey: config.publicKey!,
      endpoint: endpoint,
      allowedIPs: allowedIps,
      preSharedKey: config.preSharedKey,
      // 归一化：空串/非数字/负数一律按0处理（不发心跳），修复 Number.parseInt("") 产生NaN的隐患
      keepaliveInterval: normalizeKeepaliveInterval(config.keepaliveInterval),
    } as WGConfPeer;
  }
}

/**
 * 保活间隔归一化：空串/非数字/负数 → 0（不发心跳）
 * 用户显式填0或清空输入框均表示关闭心跳；>0 按原值保存
 */
function normalizeKeepaliveInterval(value: string): number {
  const parsed = Number.parseInt(value)
  if (Number.isNaN(parsed) || parsed < 0) {
    return 0
  }
  return parsed
}

/**
 * 合并黑/白名单草稿的元数据（key=bundleName；同一包名两份列表共存时保留一份）
 */
function makeAppFilterMeta(...itemGroups: AppFilterItem[][]): Record<string, AppFilterMeta> | undefined {
  const meta: Record<string, AppFilterMeta> = {};
  for (const items of itemGroups) {
    for (const item of items) {
      if (item.appName || item.isShared) {
        meta[item.bundleName.trim()] = { appName: item.appName, isShared: item.isShared };
      }
    }
  }
  return Object.keys(meta).length > 0 ? meta : undefined;
}

class InputRegex {
  num = `^\\d*$` // 纯数字
  port = `^\\d{0,5}$` // 端口，最多5位数
  mtu = `^\\d{0,6}$`; // mtu 最多六位数
  dns = `^[\\w.:/,\\-\\[\\]]*$`
  // 仅允许英文字符、域名、IP、IPv6、端口允许的字符（字母数字、.、:、/、,、-、[]）
  // 用于局域网IP（v4/v6 双栈逗号分隔）与 Peer 地址/路由段，合法性由保存期强校验兜底
  noSpace = `^[\w.:/,\\-\[\]]*$`
}
