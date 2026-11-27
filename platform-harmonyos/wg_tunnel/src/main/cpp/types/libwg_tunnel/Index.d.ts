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
import { DeviceRegisterConfig, KeyPair, StreamLogMessage, WGConf, Endpoint } from '../../../ets/model/entity/napi_entity';

export const makeKeyPair: () => Promise<KeyPair>;

export const genPrivateKey: () => Promise<string>;

export function genPublicKey(privateKey: string): Promise<string>;

export function readWGConf(conf: string): Promise<WGConf>;

export function wgConfToOfficialStr(conf: WGConf): Promise<string>;

export function isIpv4(ip: string): Promise<boolean>;

export function isIpv6(ip: string): Promise<boolean>;

/**
 * 是否为IP地址，ipv4或者ipv6
 * @param ip
 * @returns
 */
export function isIpAddress(ip: string): Promise<boolean>;

/**
 * 是否为域名
 * @param domain
 * @returns
 */
export function isValidDomain(domain: string): Promise<boolean>;

/**
 * 是否为base64位的Key
 * @param key
 * @returns
 */
export function isValidBase64Key(key: string): Promise<boolean>;

/**
 * 将域名转为IP，优先解析IPv4，如果失败则解析IPv6
 */
export function dnsToIp(domain: string): Promise<string>;

/**
 * 将域名转为IP，指定IP类型
 * @param domain 域名
 * @param type IP类型：4=IPv4, 6=IPv6
 */
export function dnsToIpWithType(domain: string, type: number): Promise<string>;

/**
 * 向指定DNS服务器直接查询（绕过系统解析器）
 * 用于规避路由器DNS对自家DDNS域名返回NAT硬回流内网IP的问题
 *
 * @param domain 域名
 * @param type 4=IPv4(A记录) 6=IPv6(AAAA记录)
 * @param server DNS服务器IPv4地址，如 223.5.5.5
 */
export function dnsToIpFromServer(domain: string, type: number, server: string): Promise<string>;

/**
 * @author leojay`fu
 */
export class WireGuardDevice {

  constructor(config: DeviceRegisterConfig);

  /**
   * 创建链接，并且获取 socket的描述符
   *
   * @param config 链接配置
   * @param listener socket fd 切换通知
   * @returns socket 连接符
   */
  // @ts-ignore
  async initVpn(listener: (fd: number) => void): Promise<number>;

  /**
   * 添加数据流监听接口
   * @param listener
   * @returns
   */
  // @ts-ignore
  async setStreamLogListener(listener: (msg: StreamLogMessage) => void): Promise<void>;

  // @ts-ignore
  async start(tunFd: number): Promise<void>;

  /**
   * 运行时重建底层socket（保留会话与epoll），经fd变更回调通知宿主重新protect。
   * 新fd绑定到已记录的本端端口——端口不因换fd而变化。仅供进程冻结恢复时使用：
   * 网络切换与握手失联都不换fd（握手失联由C层在原socket上重新握手）。
   * @returns 新的socket fd
   */
  // @ts-ignore
  async resetSocket(): Promise<number>;

  /**
   * 运行时热更新指定Peer端点：
   * 只更新Peer发送目标，会话/密钥/TUN/socket全保留，本端端口不变。
   * 仅用于固定IP端点；域名端点由C层自己解析维护，见 resolvePeerEndpoint。
   * @param peerIndex 构建配置中的Peer序号
   * @param endpoint 新端点（address:{ip,isIpv4}, port）
   */
  // @ts-ignore
  async updatePeerEndpoint(peerIndex: number, endpoint: Endpoint): Promise<void>;

  /**
   * 当前已绑定并记录的本端端口（尚未初始化返回0）。
   * 未指定监听端口时由系统分配并记为首次连接端口；指定端口被占用时为退让后的端口。
   * 宿主持久化该值，在非手动重建/进程重启时经listenerPort传回即可在同一端口恢复socket。
   * @returns 本端端口
   */
  // @ts-ignore
  async getLocalPort(): Promise<number>;

  /**
   * 立即向指定Peer强制发起握手（端点热切换/网络切换/冻结恢复后主动验证连通）。
   * 须在fd protect完成后调用；握手响应到达即证明链路可用。
   * @param peerIndex 构建配置中的Peer序号
   * @returns 是否成功发出（false=发送失败，心跳线程稍后自然重试）
   */
  // @ts-ignore
  async handshakePeer(peerIndex: number): Promise<boolean>;

  /**
   * 提醒C层重新解析指定Peer的域名（域名端点由C层自己维护：网络切换等场景宿主只发提醒，
   * 不解析域名、不下发IP）。
   * 解析在C层独立线程进行：地址变了更新端点并强制握手，地址没变也握手
   * （让对端学到当前网络的源地址）；会话/密钥/TUN/socket全保留。
   * @param peerIndex 构建配置中的Peer序号
   * @returns 是否已受理（false=该Peer不是域名端点，改用 handshakePeer）
   */
  // @ts-ignore
  async resolvePeerEndpoint(peerIndex: number): Promise<boolean>;

  // @ts-ignore
  async close(): Promise<void>;
}

