export interface KeyPair {
  privateKey: string;
  publicKey: string;
}

/**
 * @author leojay`fu
 */
export interface DeviceRegisterConfig {
  device: DeviceConfig; // 客户端配置
  peers: PeerConfig[]; // 对等端配置列表
}

/**
 * @author leojay`fu
 */
export interface DeviceConfig {
  deviceName: string; // 设备名称
  privateKey: string; // 本地私钥
  listenerPort?: number; //本地监听端口(空或0=系统分配；首次连接后端口保持稳定，非手动重建沿用；被占用时退让到别的端口)
  bindAddress?: IPAddress; // 绑定本地ip，一般是null，如果有多网卡情况，可以指定ip监听。
  addresses?: IPAddress[]; // 本端隧道地址（v4/v6）。核心据此代答发往本端的 ICMP/ICMPv6 echo request；不传则不代答
}

/**
 * @author leojay`fu
 */
export interface PeerConfig {
  publicKey: string; // 对等节点的PublicKey 必有
  endpoint: Endpoint; // 远端IP、端口 必有
  allowedIps: IPAddressArea[]; // 允许访问的IP规则 必须有，通过这个去选择流量
  preSharedKey?: string; // 预共享密钥。可选
  keepaliveInterval?: number; // 保活时间间隔 s
  // 以下四项仅端点由域名解析得到时下发：核心据此自己维护端点（握手持续失败、握手包来源与端点
  // 不一致时重新解析），宿主在网络切换时只需发提醒（resolvePeerEndpoint）。固定IP端点不传
  domain?: string; // 对端域名
  dnsMode?: DnsResolveMode; // 域名解析偏好
  dnsScope?: DnsScope; // 域名解析范围
  resolveDnsServers?: string[]; // 为该域名填写的解析 DNS（IP 或域名；直查，不经过系统 DNS 缓存）
}

/**
 * @author leojay`fu
 */
export interface IPAddress {
  ip: string;
  isIpv4: boolean; // true表示为ipv4， 否则为 ipv6
}


/**
 * ip端点
 * ip地址和端口
 * @author leojay`fu
 */
export interface Endpoint {
  address: IPAddress;
  port: number;
}

/**
 * 地址区域，有掩码
 */
export interface IPAddressArea {
  address: IPAddress;
  cidr: number; // -1表示没有掩码
}


export interface WGConf {
  inter: WGConfInterface;
  peers: WGConfPeer[]
}

/**
 * 应用过滤条目的元数据
 * 与 excludedApplications/includedApplications 中的 bundleName 一一对应
 * 存储在 WGConfInterface.appFilterMeta 中，key 为 bundleName
 */
export interface AppFilterMeta {
  /** 应用名称（如"微信"），分享添加时自动填充 */
  appName?: string;
  /** 是否通过分享面板添加（分享条目不可编辑，只能删除） */
  isShared?: boolean;
}

/**
 * 应用过滤生效模式枚举
 * 定义在 .ts 中（.ts 不能 import .ets，枚举须与 WGConfInterface 同文件；.ets 侧从本文件 import）；
 * 运行时即 number，napi 胶水零适配
 * - NONE: 无过滤（默认）
 * - EXCLUDED: 黑名单，对应 VpnConfig.blockedApplications
 * - INCLUDED: 白名单，对应 VpnConfig.trustedApplications
 */
export enum AppFilterMode {
  NONE = 0,
  EXCLUDED = 1,
  INCLUDED = 2,
}

export interface WGConfInterface {
  deviceName: string;
  privateKey: string;
  /**
   * 接口地址（旧单地址字段，兼容保留：读取走 getIpAreas()，保存时与 ipAreas 双写、
   * 取首个 IPv4 优先，旧版 App 读新配置仍可用主地址）
   */
  ipArea?: IPAddressArea;
  /** 接口地址列表（v4/v6 多地址双栈，官方 conf 的 Address 逗号分隔） */
  ipAreas?: IPAddressArea[];
  listenerPort?: number,
  dns: IPAddress[];
  mtu?: number;
  excludedApplications?: string[];
  includedApplications?: string[];
  /**
   * 应用过滤生效模式
   * 黑/白名单两份列表独立保留，数组非空不代表启用，以该字段为准；
   * 旧配置缺省时按数组推断（见 AppFilterMode.ets 的 resolveAppFilterMode）
   */
  appFilterMode?: AppFilterMode;
  /** 应用过滤元数据，key 为 bundleName，记录应用名和来源 */
  appFilterMeta?: Record<string, AppFilterMeta>;
}

export interface WGConfPeer {
  publicKey: string;
  endpoint: WebSitePoint; // 要建立链接的站点地址
  allowedIPs: IPAddressArea[]; // 需要路由的ip地址域
  keepaliveInterval: number; // 保活间隔
  preSharedKey?: string; // 共享密钥，可能为null
}

export enum SiteUrlType {
  ERROR = 0,
  IPv4 = 1, IPv6 = 2, Domain = 3,
}

/**
 * DNS解析偏好（互斥单选）
 */
export enum DnsResolveMode {
  PREFER_IPV4 = 0,  // 默认优先IPv4，解析失败回退IPv6
  PREFER_IPV6 = 1,  // 优先IPv6，解析失败回退IPv4
  FORCE_IPV6 = 2,   // 强制IPv6，只解析IPv6
  FORCE_IPV4 = 3,   // 强制IPv4，只解析IPv4
}

/**
 * DNS解析范围（互斥单选）
 *
 * 填写的解析 DNS、权威服务器或系统解析器给出私网地址时（本地 DNS 常对自家 DDNS 域名
 * 返回 NAT 硬回流的内网 IP），公网 DNS 返回的是广域网地址。此选项决定两种结果的取舍：
 * - PREFER_WAN：结果为私网地址时，向公网DNS直查广域网地址（默认）
 * - PREFER_LOCAL：保留该结果（适用于本地内网有对应服务的场景）
 */
export enum DnsScope {
  PREFER_WAN = 0,   // 优先广域网地址（默认）
  PREFER_LOCAL = 1, // 优先本地解析地址
}

/**
 * 站点：域名或者ip地址 和 端口
 * 域名和ip地址都可
 */
export interface WebSitePoint {
  ipStrOrDomain: string; // ip地址或者域名
  port: number; // 远程端口，没有默认80
  type: SiteUrlType;
  forceIpv6?: boolean; // 兼容旧字段（废弃，但保留读取）
  dnsMode?: DnsResolveMode; // 新的互斥解析偏好
  dnsScope?: DnsScope; // 解析范围：优先广域网/优先本地（缺省=优先广域网）
  resolveDnsServers?: string[]; // 为域名填写的解析 DNS（应用自有字段，不进导出的 conf）
}

/**
 * 数据方向
 */
export enum StreamDirection { RECEIVE = 1, SEND = 2 }

/**
 * 流数据计算
 * 每个Peer单独计算
 */
export interface StreamCalculate {
  length: number; // 当前数据大小
  receiveTotal: number; // 接收总数据量
  sendTotal: number; // 发送总数据量
}

export enum MessageType {
  // 无效消息类型，用于初始化或错误处理
  INVALID = 0,
  HANDSHAKE_INITIATION = 1,
  HANDSHAKE_RESPONSE = 2,
  HANDSHAKE_COOKIE = 3,
  DATA = 4,
  /**
   * 【非协议消息】Socket 链路异常事件（native上报，success=false）
   * 由 C 层在连续发送失败/读线程自愈耗尽时发出，宿主按类型消费：
   * VEA 立即重建隧道，主进程计为外发活动信号；不进入通知统计。
   */
  SOCKET_ERROR = 250
}

export class Timestamp extends Number {
  constructor(value: number) {
    super(value);
  }

  static from(value: number | Timestamp): Timestamp {
    if (value instanceof Timestamp) {
      return value;
    }
    return new Timestamp(value);
  }

  getFullYear(): number {
    return new Date(this.valueOf()).getFullYear();
  }

  getMonth(): number {
    return new Date(this.valueOf()).getMonth() + 1;
  }

  getDate(): number {
    return new Date(this.valueOf()).getDate();
  }

  getHours(): number {
    return new Date(this.valueOf()).getHours();
  }

  getMinutes(): number {
    return new Date(this.valueOf()).getMinutes();
  }

  getSeconds(): number {
    return new Date(this.valueOf()).getSeconds();
  }

  getMilliseconds(): number {
    return new Date(this.valueOf()).getMilliseconds();
  }

  format(pattern: string = 'yyyy-MM-dd HH:mm:ss:SSS'): string {
    const date = new Date(this.valueOf());
    const year = date.getFullYear().toString();
    const month = this.pad(date.getMonth() + 1);
    const day = this.pad(date.getDate());
    const hours = this.pad(date.getHours());
    const minutes = this.pad(date.getMinutes());
    const seconds = this.pad(date.getSeconds());
    const ms = this.pad(date.getMilliseconds(), 3);

    return pattern
      .replace('yyyy', year)
      .replace('MM', month)
      .replace('dd', day)
      .replace('HH', hours)
      .replace('mm', minutes)
      .replace('ss', seconds)
      .replace('SSS', ms);
  }

  toString(): string {
    return this.format();
  }

  toLocaleString(): string {
    return new Date(this.valueOf()).toLocaleString();
  }

  private pad(num: number, length: number = 2): string {
    return num.toString().padStart(length, '0');
  }
}

export interface StreamLogMessage {
  timestamp: number,
  publicKey: string; // 使用PublicKey作为主键
  peerIndex: number; // 顺序索引
  messageType: MessageType; // 数据类型
  direction: StreamDirection; // 数据方向
  sc: StreamCalculate; // 数据大小
  success: boolean;
  msg: string;
}
