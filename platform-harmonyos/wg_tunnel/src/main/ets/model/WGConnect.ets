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

import native, { WireGuardDevice } from 'libwg_tunnel.so';
import { WGDBConf, WGDeviceConfig } from './entity/WGConfigEntity';
import { vpnExtension } from '@kit.NetworkKit';
import { LLog } from '../tools/LLog';
import WGAppException from '../error/WGAppException';
import { IPAddress, IPAddressArea, PeerConfig, StreamLogMessage, AppFilterMode, DnsResolveMode, DnsScope } from './entity/napi_entity';
import { resolveAppFilterMode } from './entity/AppFilterMode';
import { RouteSkipSummary, buildRouteSkipWarning } from './RouteSkipPolicy';
import { isIpLiteral } from './ParamsRegex';
import { WireGuard } from './WGHelper';
import Tools from '../tools/tools';
import { dnsResolveByMode, getDnsMode, getDnsScope, getResolveDnsServers } from '../tools/DnsResolve';

const TAG = "WG连接"

/**
 * 剥除 IPv6 地址两端方括号（历史导入数据可能存有 [fd00::2] 格式，
 * 直接传给 vpnExtension.create 会失败）
 */
function stripIpv6Brackets(ip: string): string {
  if (ip.startsWith('[') && ip.endsWith(']')) {
    return ip.substring(1, ip.length - 1);
  }
  return ip;
}

/**
 * 处理VPN连接
 *
 * Created on 2026/7/11.
 * @author leojay`fu
 */
export class VpnConnHelper {
  vpnConnection: vpnExtension.VpnConnection
  private client: WireGuardDevice;
  private config: WGDeviceConfig;
  /** 最近一次fd的protect任务：swapSocket等待其完成后才返回，密封"新fd未保护先发包"窗口 */
  private latestProtectTask?: Promise<void>;
  /** 路由/DNS降级告警是否已提示过（每次连接实例仅一次，避免重建隧道时重复打扰） */
  private routeSkipNotified: boolean = false;

  constructor(vpnConnection: vpnExtension.VpnConnection, config: WGDeviceConfig) {
    this.vpnConnection = vpnConnection;
    this.config = config;
    this.client = new native.WireGuardDevice(config);
  }

  setStreamListener(listener: (msg: StreamLogMessage) => void): VpnConnHelper {
    this.client.setStreamLogListener(listener)
    return this;
  }

  /**
   * 运行时重建底层socket（保留会话与epoll），并等待新fd的protect完成。
   * 仅用于进程冻结恢复：冻结期间旧fd的网络路径可能已失效。新fd绑定到已记录的本端
   * 端口——端口不因换fd而变化，对端凭原端点仍可被动发起握手。网络切换与握手失联
   * 都不换fd（握手失联由C层在原socket上重新握手，网络切换靠C层重解析域名端点/重新握手）。
   *
   * C层swapSocket返回前会同步触发fd变更回调（NAPI主线程直调），此处等待回调中
   * 发起的protect(newFd)完成后才返回，密封"新fd未保护先发包"的路由回环窗口。
   * 剩余暴露仅为C层心跳/TUN线程在protect IPC延迟内的毫秒级发送，按可接受的
   * 在途丢包处理。
   *
   * @returns 新的socket fd
   * @throws WGAppException 重建失败；protect失败时随Promise拒绝抛出（调用方可转整体重建兜底）
   */
  async swapSocket(): Promise<number> {
    const fd = await this.client.resetSocket()
    if (fd < 0) {
      throw new WGAppException(`Socket重建异常：${fd}`)
    }
    if (this.latestProtectTask != undefined) {
      await this.latestProtectTask
      this.latestProtectTask = undefined
    }
    LLog.info(TAG, `swapSocket完成，新fd=${fd}`)
    return fd
  }

  /**
   * 网络切换后刷新全部Peer的端点（会话/密钥/TUN/socket全保留，本端端口不变，不拆隧道）：
   * - 域名端点：提醒C层重新解析域名。解析是阻塞调用，由C层独立线程完成——地址变了更新
   *   端点并强制握手，地址没变也握手（让对端学到当前网络的源地址）
   * - 固定IP端点：无域名可解析，直接强制握手
   *
   * 这里不做域名解析：域名端点由C层按域名维护，网络切换的重解析与握手失联时的自愈都在C层，
   * 宿主只发提醒。
   */
  async refreshEndpoints(): Promise<void> {
    for (let i = 0; i < this.config.peers.length; i++) {
      const accepted = await this.client.resolvePeerEndpoint(i)
      if (!accepted) {
        await this.handshakePeer(i)
      }
    }
  }

  /**
   * 当前已绑定并记录的本端端口（尚未初始化返回0）
   * 未指定监听端口时由系统分配并记为首次连接端口；指定端口被占用时为C层退让后的端口
   */
  async getLocalPort(): Promise<number> {
    return this.client.getLocalPort()
  }

  /**
   * 立即向指定Peer强制发起握手（端点热切换/网络切换/冻结恢复后验证连通）
   * 发送失败（如创建过频）不打断流程：心跳线程按既有节奏自然重试
   */
  async handshakePeer(peerIndex: number): Promise<void> {
    const sent = await this.client.handshakePeer(peerIndex)
    if (!sent) {
      LLog.warn(TAG, `handshakePeer peer=${peerIndex} 发起失败，待心跳自然重试`)
    }
  }

  /** 向全部Peer发起强制握手（网络切换/进程冻结恢复后的整体连通验证） */
  async handshakeAll(): Promise<void> {
    for (let i = 0; i < this.config.peers.length; i++) {
      await this.handshakePeer(i)
    }
  }

  /**
   * @throws
   */
  async startServer() {
    LLog.info(TAG, "start server")
    const built = makeVpnConfig(this.config)
    const vpnConfig = built.vpnConfig
    LLog.debug(TAG, `vpnConfig: ${JSON.stringify(vpnConfig)}`)

    // 启动并创建一个 socketFd
    LLog.info(TAG, "client initVpn")
    const socketFd = await this.client.initVpn(async (fd: number) => {
      LLog.info(TAG, `Socket FD更新: ${fd}`)
      // 记录protect任务供swapSocket等待；单独附catch避免未处理的Promise拒绝
      const task = this.vpnConnection.protect(fd)
      this.latestProtectTask = task
      task.catch((e: BusinessError) => {
        LLog.error(TAG, `protect(fd=${fd})失败: ${JSON.stringify(e)}`)
      })
    });
    if (socketFd < 0) {
      throw new WGAppException(`Socket 通道建立异常：${socketFd}`);
    }
    LLog.info(TAG, "socket 创建")
    // 保护 socket
    await this.vpnConnection.protect(socketFd);
    LLog.info(TAG, "socket 保护")

    // 生成VPN ID 多VPN服务时使用 配置到vpnConfig 中
    // const vpnId = await this.vpnConnection.generateVpnId();
    // vpnConfig.vpnId = vpnId;

    // 启动 VPN
    LLog.info(TAG, "tun create")
    const tunFd = await this.vpnConnection.create(vpnConfig)
    // 启动VPN双读取线程（socket和VPN读取）
    LLog.info(TAG, "client start fd=%d", tunFd)
    await this.client.start(tunFd);
    LLog.info(TAG, "VPN 启动成功")
    this.notifyRouteSkipOnce(built.skip)
  }

  /**
   * 路由/DNS降级告警（连接成功后的非异常提示，type=route_skip）：
   * 每次连接实例只提示一次，避免网络切换重建隧道时重复打扰
   */
  private notifyRouteSkipOnce(skip: RouteSkipSummary): void {
    if (this.routeSkipNotified) {
      return;
    }
    const warning = buildRouteSkipWarning(skip);
    if (warning.length === 0) {
      return;
    }
    this.routeSkipNotified = true;
    LLog.warn(TAG, `VPN配置降级：${warning}`);
    WireGuard.event.publishVpnThrow({ type: 'route_skip', message: warning });
  }

  /**
   * 停止VPN服务（shutdown收尾）
   *
   * 顺序：destroy（注销系统VPN配置：路由+DNS——唯一拆除入口，等待真实完成结果，
   * 绝不超时放弃：放弃后进程随即被主进程关闭，在途destroy被丢弃→系统DNS/路由
   * 残留需重启手机）→ client.close()（停止VPN服务：停线程+关UDP socket）。
   *
   * 长时间无返回的处理在调用方/UI层：开关事务20s超时解锁并提示，本方法必须
   * 等到destroy的真实结果才能广播serviceStopped（明确回复=网络已拆干净）。
   *
   * @throws destroy失败时原样抛出，交调用方广播残留提示
   */
  async stopServer(): Promise<void> {
    // 1. 注销系统VPN配置（等待真实完成结果）
    await this.vpnConnection.destroy();
    LLog.info(TAG, 'vpnConnection.destroy完成：系统VPN配置已注销');
    // 2. 停止VPN服务（C层：停线程+关UDP socket）
    await this.client.close();
    LLog.info(TAG, 'VPN服务已停止');
  }
}

/**
 * 将客户端配置转为Vpn配置（含降级跳过统计）
 *
 * 路由网关按地址族匹配本端同族接口地址（系统 create() 要求路由与网关同族）。
 * 缺同族地址的路由段降级跳过不阻断整体连接（如华硕开 IPv6 导出
 * AllowedIPs=0.0.0.0/0,::/0 而接口仅配 IPv4：跳过 ::/0，IPv4 正常走隧道并告警）；
 * 仅当全部路由都被跳过时抛异常指引配置同族地址（此时隧道无意义）。
 * DNS 中非 IP 字面量条目（域名等）同样无法下发给系统，一并过滤计入告警。
 *
 * @param config
 * @returns vpnConfig 系统VPN配置；skip 降级跳过统计（连接成功后用于告警）
 */
export interface VpnConfigBuildResult {
  vpnConfig: vpnExtension.VpnConfig;
  skip: RouteSkipSummary;
}

export function makeVpnConfig(config: WGDeviceConfig): VpnConfigBuildResult {
  // 接口地址列表（v4/v6 多地址双栈），剥方括号兜底历史导入数据
  const vpnIps = config.vpn.vpnIps;
  if (vpnIps.length === 0) {
    throw new WGAppException("局域网IP地址不能为空");
  }
  // Interface Address 支持无掩码配置（cidr=-1 表示未指定），
  // 创建VPN时归一化为默认掩码（IPv4 /32、IPv6 /128），否则 prefixLength=-1 导致create失败
  const addresses: vpnExtension.LinkAddress[] = vpnIps.map((ipArea: IPAddressArea) => {
    return {
      address: { address: stripIpv6Brackets(ipArea.address.ip), family: ipArea.address.isIpv4 ? 1 : 2 },
      prefixLength: (ipArea.cidr != undefined && ipArea.cidr >= 0)
        ? ipArea.cidr : (ipArea.address.isIpv4 ? 32 : 128),
    } as vpnExtension.LinkAddress
  })
  const dns = config.vpn.dns ?? []
  const mtu = config.vpn.mtu ?? 1400
  if (config.peers.length == 0) {
    throw new WGAppException("未配置Peer");
  }
  // 路由网关按地址族匹配本端同族接口地址：v4 路由用 v4 地址网关、v6 路由用 v6 地址网关；
  // 缺同族地址的段降级跳过（见函数头注释），全部被跳过则无法建立任何隧道路由
  const ipv4Gateway = vpnIps.find((it: IPAddressArea) => it.address.isIpv4);
  const ipv6Gateway = vpnIps.find((it: IPAddressArea) => !it.address.isIpv4);
  const skip: RouteSkipSummary = { kept: 0, skippedIpv4: 0, skippedIpv6: 0, skippedDns: 0 };
  const routes: vpnExtension.RouteInfo[] = [];
  for (const peer of config.peers) {
    for (const allowed of peer.allowedIps) {
      const gateway = allowed.address.isIpv4 ? ipv4Gateway : ipv6Gateway;
      if (gateway === undefined) {
        if (allowed.address.isIpv4) {
          skip.skippedIpv4++;
        } else {
          skip.skippedIpv6++;
        }
        continue;
      }
      routes.push({
        interface: "vpn-tun",
        destination: {
          address: { address: stripIpv6Brackets(allowed.address.ip), family: allowed.address.isIpv4 ? 1 : 2 },
          prefixLength: (allowed.cidr != undefined && allowed.cidr >= 0)
            ? allowed.cidr : (allowed.address.isIpv4 ? 32 : 128),
        },
        gateway: {
          address: stripIpv6Brackets(gateway.address.ip),
          family: gateway.address.isIpv4 ? 1 : 2,
        },
        hasGateway: true,
        isDefaultRoute: true,
      } as vpnExtension.RouteInfo);
    }
  }
  if (routes.length === 0 && skip.skippedIpv4 + skip.skippedIpv6 > 0) {
    const family = skip.skippedIpv4 > 0 ? 4 : 6;
    throw new WGAppException(
      `Peer 路由仅含 IPv${family} 段且未配置同族（IPv${family}）局域网地址，无法建立VPN路由`);
  }
  skip.kept = routes.length;

  // DNS 仅接受 IP 字面量：域名等条目下发系统会报参数错误（401），过滤后告警
  const dnsAddresses: string[] = [];
  for (const it of dns) {
    const ip = stripIpv6Brackets(it.ip);
    if (isIpLiteral(ip)) {
      dnsAddresses.push(ip);
    } else {
      skip.skippedDns++;
    }
  }

  const vpnConfig: vpnExtension.VpnConfig = {
    addresses: addresses,
    mtu: mtu,
    dnsAddresses: dnsAddresses,
    routes: routes,
  }

  // 校验：trustedApplications 和 blockedApplications 互斥
  const includedApps = config.vpn.includedApplications;
  const excludedApps = config.vpn.excludedApplications;
  const hasIncluded = includedApps !== undefined && includedApps.length > 0;
  const hasExcluded = excludedApps !== undefined && excludedApps.length > 0;
  if (hasIncluded && hasExcluded) {
    throw new WGAppException('黑名单(excludedApplications)和白名单(includedApplications)不能同时有值');
  }

  // 应用过滤映射：includedApplications → trustedApplications（白名单），excludedApplications → blockedApplications（黑名单）
  if (hasIncluded) {
    vpnConfig.trustedApplications = includedApps;
  } else if (hasExcluded) {
    vpnConfig.blockedApplications = excludedApps;
  }

  return { vpnConfig: vpnConfig, skip: skip };
}

/**
 * 将数据库配置转为VPN启动配置，根据端点类型和解析偏好选择DNS解析策略
 * - 如果端点已经是直接IP地址，直接使用
 * - 如果端点是域名，根据 dnsMode（默认优先IPv4/优先IPv6/强制IPv6/强制IPv4）解析
 *
 * 域名端点在这里解析一次只为了给出起始端点（解析失败即报错、不启动）；同时把域名与解析偏好
 * 随配置下发，之后端点由C层按域名自己维护（网络切换、握手失联时重解析）。
 *
 * @param conf 数据库配置
 * @returns VPN设备配置
 * @throws WGAppException 域名解析失败时抛出异常
 */
export async function makeWGConf2VpnStartConfig(conf: WGDBConf): Promise<WGDeviceConfig> {
  let peers: PeerConfig[] = await Promise.all(conf.conf.peers.map(async (item) => {
    const value = item.endpoint.ipStrOrDomain;
    let ip: string;
    let isIpv4: boolean;
    let domain: string | undefined = undefined; // 端点由域名解析得到时，域名与解析偏好一并下发给C层
    let dnsMode: DnsResolveMode | undefined = undefined;
    let dnsScope: DnsScope | undefined = undefined;
    let resolveDnsServers: string[] | undefined = undefined; // 为域名填写的解析 DNS，一并下发给C层

    if (await native.isIpAddress(value)) {
      // 直接IP地址，无需DNS解析
      ip = value;
      isIpv4 = await WireGuard.Tools.isIpv4(ip);
    } else {
      // DNS解析策略：根据 dnsMode 互斥选项解析（填写的解析 DNS、权威服务器、系统解析器依次取用）
      const mode = getDnsMode(item.endpoint);
      const scope = getDnsScope(item.endpoint);
      const dnsServers = getResolveDnsServers(item.endpoint);
      ip = await dnsResolveByMode(item.endpoint.ipStrOrDomain, mode, scope, dnsServers);
      ip = ip.trim();
      if (!ip) {
        throw new WGAppException(`域名解析失败: ${item.endpoint.ipStrOrDomain}`);
      }
      // C++ toIpStr() 对 IPv6 返回带方括号的格式如 [2001:db8::1]，需去除方括号
      // 否则传回 inet_pton(AF_INET6, ...) 时会解析失败
      ip = stripIpv6Brackets(ip);
      isIpv4 = await WireGuard.Tools.isIpv4(ip);
      domain = item.endpoint.ipStrOrDomain;
      dnsMode = mode;
      dnsScope = scope;
      resolveDnsServers = dnsServers.length > 0 ? dnsServers : undefined;
    }

    return {
      publicKey: item.publicKey,
      endpoint: {
        address: {
          ip: ip,
          isIpv4: isIpv4,
        },
        port: item.endpoint.port,
      },
      allowedIps: item.allowedIPs,
      preSharedKey: item.preSharedKey,
      keepaliveInterval: item.keepaliveInterval,
      domain: domain,
      dnsMode: dnsMode,
      dnsScope: dnsScope,
      resolveDnsServers: resolveDnsServers,
   } as PeerConfig
   }))

  // 校验：excludedApplications 和 includedApplications 互斥（仅旧数据；显式模式下两份数组可共存）
  validateAppFilterMutualExclusion(conf);

  // 按生效模式只携带对应列表：黑/白名单两份独立保留后，未生效一侧不进 VPN 启动配置
  const appFilterMode = resolveAppFilterMode(
    conf.conf.inter.appFilterMode,
    conf.conf.inter.excludedApplications,
    conf.conf.inter.includedApplications);
  const activeExcluded = appFilterMode === AppFilterMode.EXCLUDED
    ? conf.conf.inter.excludedApplications : undefined;
  const activeIncluded = appFilterMode === AppFilterMode.INCLUDED
    ? conf.conf.inter.includedApplications : undefined;

  return {
    name: conf.name,
    vpn: {
      // 接口地址列表（ipAreas 数组优先，旧配置回退单 ipArea）
      vpnIps: Tools.getIpAreas(conf.conf.inter),
      dns: conf.conf.inter.dns,
      excludedApplications: activeExcluded,
      includedApplications: activeIncluded,
    },
    device: {
      deviceName: conf.name,
      privateKey: conf.conf.inter.privateKey,
      listenerPort: conf.conf.inter.listenerPort,
      // 本端隧道地址：核心据此代答发往本端的 ICMP/ICMPv6 echo request。
      // HarmonyOS 不会把内核生成的回包送回 VPN 网卡，不代答则隧道地址 ping 不通
      addresses: Tools.getIpAreas(conf.conf.inter).map((area: IPAddressArea): IPAddress => {
        // 历史数据的 IPv6 可能带方括号，这里先剥除
        return { ip: stripIpv6Brackets(area.address.ip), isIpv4: area.address.isIpv4 } as IPAddress
      }),
    },
    peers: peers,
  }
}

/**
 * 校验 excludedApplications 和 includedApplications 互斥
 * 仅约束无显式 appFilterMode 的旧数据：双数组共存且无法判定生效模式时抛异常；
 * 显式模式存在时两份数组共存合法（生效一侧由 appFilterMode 决定，编辑保存/分享添加都会写入该字段）
 */
function validateAppFilterMutualExclusion(conf: WGDBConf): void {
  if (conf.conf.inter.appFilterMode !== undefined) {
    return;
  }
  const excluded = conf.conf.inter.excludedApplications;
  const included = conf.conf.inter.includedApplications;
  const hasExcluded = excluded !== undefined && excluded.length > 0;
  const hasIncluded = included !== undefined && included.length > 0;
  if (hasExcluded && hasIncluded) {
    throw new WGAppException('黑名单(excludedApplications)和白名单(includedApplications)不能同时有值');
  }
}