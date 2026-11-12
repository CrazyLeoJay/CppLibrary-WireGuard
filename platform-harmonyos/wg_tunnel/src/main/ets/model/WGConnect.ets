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
import { IPAddressArea, PeerConfig, StreamLogMessage } from './entity/napi_entity';
import { AppFilterMode, resolveAppFilterMode } from './entity/AppFilterMode';
import { WireGuard } from './WGHelper';
import { dnsResolveByMode, getDnsMode, getDnsScope } from '../tools/DnsResolve';

const TAG = "WG连接"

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
   * 用于网络切换后的轻量漫游：WireGuard会自动漫游到新网络源地址，无需整体重建VPN连接。
   *
   * C层swapSocket返回前会同步触发fd变更回调（NAPI主线程直调），此处等待回调中
   * 发起的protect(newFd)完成后才返回，密封"新fd未保护先发包"的路由回环窗口。
   * 剩余暴露仅为C层心跳/TUN线程在protect IPC延迟内的毫秒级发送，且只发生在
   * 网络刚切换的瞬断期，按可接受的在途丢包处理。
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
   * @throws
   */
  async startServer() {
    LLog.info(TAG, "start server")
    const vpnConfig = makeVpnConfig(this.config)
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
 * 将客户端配置转为Vpn配置
 *
 * @param config
 * @returns
 */
export function makeVpnConfig(config: WGDeviceConfig): vpnExtension.VpnConfig {
  const vpnIp = config.vpn.vpnIp!;
  const vpnAddress = vpnIp.address.ip!;
  const vpnAddressFamily = vpnIp.address.isIpv4 ? 1 : 2;
  // Interface Address 支持无掩码配置（cidr=-1 表示未指定），
  // 创建VPN时归一化为默认掩码（IPv4 /32、IPv6 /128），否则 prefixLength=-1 导致create失败
  const vpnAddressPrefixLen = (vpnIp.cidr != undefined && vpnIp.cidr >= 0)
    ? vpnIp.cidr : (vpnIp.address.isIpv4 ? 32 : 128);
  const dns = config.vpn.dns ?? []
  const mtu = config.vpn.mtu ?? 1400
  if (config.peers.length == 0) {
    throw new WGAppException("未配置Peer");
  }
  const routes: vpnExtension.RouteInfo[] = config.peers.map((peer) => {
    const remoteIp = peer.endpoint;
    return peer.allowedIps.map((allowed: IPAddressArea) => {
      return {
        interface: "vpn-tun",
        destination: {
          address: { address: allowed.address.ip, family: allowed.address.isIpv4 ? 1 : 2 },
          prefixLength: (allowed.cidr != undefined && allowed.cidr >= 0)
            ? allowed.cidr : (allowed.address.isIpv4 ? 32 : 128),
        },
        gateway: {
          address: vpnAddress,
          family: vpnAddressFamily,
        },
        hasGateway: true,
        isDefaultRoute: true,
      } as vpnExtension.RouteInfo
    })
  }).flat()

  const vpnConfig: vpnExtension.VpnConfig = {
    addresses: [{
      address: { address: vpnAddress, family: vpnAddressFamily }, prefixLength: vpnAddressPrefixLen
    }],
    mtu: mtu,
    dnsAddresses: dns.map((it) => it.ip),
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

  return vpnConfig;
}

/**
 * 将数据库配置转为VPN启动配置，根据端点类型和解析偏好选择DNS解析策略
 * - 如果端点已经是直接IP地址，直接使用
 * - 如果端点是域名，根据 dnsMode（默认优先IPv4/优先IPv6/强制IPv6/强制IPv4）解析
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

    if (await native.isIpAddress(value)) {
      // 直接IP地址，无需DNS解析
      ip = value;
      isIpv4 = await WireGuard.Tools.isIpv4(ip);
    } else {
      // DNS解析策略：根据 dnsMode 互斥选项解析
      const mode = getDnsMode(item.endpoint);
      const scope = getDnsScope(item.endpoint);
      ip = await dnsResolveByMode(item.endpoint.ipStrOrDomain, mode, scope);
      ip = ip.trim();
      if (!ip) {
        throw new WGAppException(`域名解析失败: ${item.endpoint.ipStrOrDomain}`);
      }
      // C++ toIpStr() 对 IPv6 返回带方括号的格式如 [2001:db8::1]，需去除方括号
      // 否则传回 inet_pton(AF_INET6, ...) 时会解析失败
      if (ip.startsWith('[') && ip.endsWith(']')) {
        ip = ip.substring(1, ip.length - 1);
      }
      isIpv4 = await WireGuard.Tools.isIpv4(ip);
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
      keepaliveInterval: item.keepaliveInterval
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
      vpnIp: conf.conf.inter.ipArea,
      dns: conf.conf.inter.dns,
      excludedApplications: activeExcluded,
      includedApplications: activeIncluded,
    },
    device: {
      deviceName: conf.name,
      privateKey: conf.conf.inter.privateKey,
      listenerPort: conf.conf.inter.listenerPort,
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