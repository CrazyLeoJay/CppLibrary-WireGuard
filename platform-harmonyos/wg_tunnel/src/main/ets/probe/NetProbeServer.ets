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
 * 连通性探针服务（设置页「连通性探针」开关控制；启停见 NetProbeService）
 *
 * 用途：验证「能否主动访问手机上应用里的服务」。HarmonyOS 按 socket 属主 uid 决定
 * 回包是否进三方 VPN 的虚拟网卡——应用 uid 的 socket 回包走隧道；内核生成的回包、
 * shell/系统进程的回包走物理网络。本服务跑在应用进程里，是对端可达性最贴近
 * 真实场景的验证对象。
 *
 * 接口：
 * - HTTP  TCP 18080  任意请求 → 200 JSON：请求行（method/path）、对端地址 peer。
 *                      连上后 400ms 内没读到请求行就直接回通用应答（兜底，见下）
 * - UDP   18081     任意数据报 → JSON：载荷文本 echo、对端地址 peer
 *
 * 应答里的 peer 用来判读路径：经 WireGuard 服务端 masquerade 时是服务端的隧道地址，
 * 与请求方的出口地址不同。对端地址取自 message 事件自带的 remoteInfo。
 *
 * 【请求解析必须用保留换行的 decodeRequest()】bytesToText() 为了把内容放进应答体会把
 * 换行替换成空格，拿它找请求行的结束符永远找不到，请求会被一直当成「没收完」——
 * 2026-11-27 真机上 TCP 从第一版起「握手成功、永不应答」就是这个原因（当时还被误判成
 * 收包事件不触发；实测应用在前台、后台收包事件都正常）。
 *
 * 【兜底】连接建立 400ms 内没读到请求行（对端连上后不发数据，或数据迟迟未到），直接回
 * 一个不带请求行的通用应答，约 2 秒后关闭，让只测「能否连上」的客户端也有结果。
 *
 * Created on 2026/11/26.
 * @author leojay`fu
 */
import { socket, connection } from '@kit.NetworkKit';
import { BusinessError } from '@kit.BasicServicesKit';
import { LLog } from '../tools/LLog';

const TAG = 'NetProbe';

/** 服务名称，所有应答都带 */
const SERVICE_NAME = 'netprobe';

/** 单连接未处理请求的缓冲上限：超过仍没有换行视为异常流量，断开连接 */
const MAX_PENDING_BYTES: number = 8192;

/** 发送应答的等待上限：超时只记日志，不让一次异常请求拖住服务 */
const SEND_WAIT_MS: number = 3000;

/** 连接建立后多久没读到请求行就直接应答 */
const REPLY_WITHOUT_REQUEST_MS: number = 400;

/** 直接应答后多久关闭连接：给对端留出读取应答的时间 */
const CLOSE_AFTER_DIRECT_REPLY_MS: number = 2000;

/** 取对端地址的等待上限：取不到就不带，不耽误应答 */
const PEER_WAIT_MS: number = 300;

/** HTTP 应答体 */
export interface HttpReply {
  service: string;
  proto: string;
  /** 请求行里的方法；没读到请求行为空串 */
  method: string;
  /** 请求行里的路径；没读到请求行为空串 */
  path: string;
  /** 本端看到的对端地址：请求从谁那里来；取不到为空串 */
  peer: connection.NetAddress;
}

/** UDP 应答体 */
export interface UdpReply {
  service: string;
  proto: string;
  /** 载荷文本 */
  echo: string;
  bytes: number;
  /** 本端看到的对端地址：数据报从谁那里来 */
  peer: connection.NetAddress;
}

/** 一条 TCP 连接的处理状态 */
interface ConnState {
  /** 已开始应答：之后到达的数据不再处理 */
  replying: boolean;
  /** 尚未凑齐一行的请求数据 */
  pending: string;
  /** 没读到请求行时的直接应答定时器 */
  directReplyTimer: number;
  /** 直接应答路径下的关闭定时器 */
  closeTimer: number;
}

/**
 * 字节转单行文本：可见 ASCII 原样，换行/制表符换成空格，其余字节转 %XX。
 * 只用于放进应答体——结果是纯 ASCII 的单行，Content-Length 可按字符数计。
 * 【不能用来解析请求】换行被换掉了，找不到请求行的结束符。
 */
export function bytesToText(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let text = '';
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (b >= 0x20 && b < 0x7f) {
      text += String.fromCharCode(b);
    } else if (b === 0x0a || b === 0x0d || b === 0x09) {
      text += ' ';
    } else {
      text += '%' + b.toString(16).padStart(2, '0').toUpperCase();
    }
  }
  return text;
}

/**
 * 请求字节转文本：只保留换行符和可见 ASCII（按行切分请求要用换行），其余字节一律换成空格。
 * 得到的请求行是纯 ASCII，可以原样放进应答体。
 */
function decodeRequest(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let text = '';
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (b === 0x0a || (b >= 0x20 && b < 0x7f)) {
      text += String.fromCharCode(b);
    } else {
      text += ' ';
    }
  }
  return text;
}

export class NetProbeServer {
  static readonly DEFAULT_TCP_PORT: number = 18080;
  static readonly DEFAULT_UDP_PORT: number = 18081;

  /** 监听端口（未启动为 0） */
  boundTcpPort: number = 0;
  boundUdpPort: number = 0;

  private tcpServer?: socket.TCPSocketServer;
  private udp?: socket.UDPSocket;
  private readonly tcpClients: socket.TCPSocketConnection[] = [];
  private readonly conns: Map<socket.TCPSocketConnection, ConnState> = new Map();

  /**
   * 启动 TCP 与 UDP 两个监听
   *
   * @throws 端口被占用、无网络权限等 BusinessError（可能只成功了一半，失败后应调用 stop）
   */
  async start(tcpPort: number = NetProbeServer.DEFAULT_TCP_PORT,
    udpPort: number = NetProbeServer.DEFAULT_UDP_PORT): Promise<void> {
    this.tcpServer = socket.constructTCPSocketServerInstance();
    this.tcpServer.on('connect', (client: socket.TCPSocketConnection) => {
      this.onTcpConnect(client);
    });
    this.tcpServer.on('error', (err: BusinessError) => {
      LLog.warn(TAG, `TCP server error: ${err.code} ${err.message}`);
    });
    // 端口是固定值：占用时 listen/bind 直接抛错，不会随机分配
    await this.tcpServer.listen({ address: '0.0.0.0', port: tcpPort });
    this.boundTcpPort = tcpPort;

    this.udp = socket.constructUDPSocketInstance();
    this.udp.on('message', (info: socket.SocketMessageInfo) => {
      this.onUdpMessage(info);
    });
    this.udp.on('error', (err: BusinessError) => {
      LLog.warn(TAG, `UDP server error: ${err.code} ${err.message}`);
    });
    await this.udp.bind({ address: '0.0.0.0', port: udpPort });
    this.boundUdpPort = udpPort;

    LLog.info(TAG, `探针服务已启动: tcp=${this.boundTcpPort} udp=${this.boundUdpPort}`);
  }

  /** 停止并释放两个监听（可重复调用，启动到一半也可以调用） */
  async stop(): Promise<void> {
    for (const client of this.tcpClients.slice()) {
      await this.closeQuietly((): Promise<void> => client.close());
    }
    for (const client of this.tcpClients.slice()) {
      this.forgetClient(client);
    }
    if (this.tcpServer != undefined) {
      await this.closeQuietly((): Promise<void> => this.tcpServer!.close());
      this.tcpServer = undefined;
    }
    if (this.udp != undefined) {
      await this.closeQuietly((): Promise<void> => this.udp!.close());
      this.udp = undefined;
    }
    LLog.info(TAG, '探针服务已停止');
  }

  private onTcpConnect(client: socket.TCPSocketConnection): void {
    LLog.debug(TAG, 'TCP connected');
    // 持有连接对象直到关闭：官方 FAQ 指出 client 被回收后不会再收到任何事件
    this.tcpClients.push(client);
    const state: ConnState = {
      replying: false,
      pending: '',
      directReplyTimer: setTimeout((): void => {
        this.replyDirectly(client);
      }, REPLY_WITHOUT_REQUEST_MS),
      closeTimer: setTimeout((): void => {
        this.closeQuietly((): Promise<void> => client.close());
        this.forgetClient(client);
      }, CLOSE_AFTER_DIRECT_REPLY_MS)
    };
    this.conns.set(client, state);
    client.on('message', (info: socket.SocketMessageInfo) => {
      this.onTcpMessage(client, info);
    });
    client.on('close', () => {
      this.forgetClient(client);
    });
    client.on('error', (err: BusinessError) => {
      LLog.debug(TAG, `TCP client error: ${err.code} ${err.message}`);
      this.forgetClient(client);
    });
  }

  private onTcpMessage(client: socket.TCPSocketConnection, info: socket.SocketMessageInfo): void {
    const state: ConnState | undefined = this.conns.get(client);
    if (state == undefined || state.replying) {
      return;
    }
    const remote: socket.SocketRemoteInfo | undefined = info.remoteInfo;
    const from: string = remote != undefined ? `${remote.address}:${remote.port}` : 'unknown';
    LLog.debug(TAG, `TCP message ${info.message.byteLength} bytes from ${from}`);
    const buffered: string = state.pending + decodeRequest(info.message);
    // 读到请求的第一行就应答：HTTP 只需请求行
    const end: number = buffered.indexOf('\n');
    if (end < 0) {
      if (buffered.length > MAX_PENDING_BYTES) {
        // 迟迟没有换行的异常流量：断开，避免缓冲无界增长
        this.closeQuietly((): Promise<void> => client.close());
        this.forgetClient(client);
        return;
      }
      state.pending = buffered;
      return;
    }
    state.pending = buffered.substring(end + 1);
    this.replyHttp(client, buffered.substring(0, end).trim(), remote);
  }

  /** 读到了请求行：应答并关闭 */
  private async replyHttp(client: socket.TCPSocketConnection, requestLine: string,
    remote: socket.SocketRemoteInfo | undefined): Promise<void> {
    const state: ConnState | undefined = this.conns.get(client);
    if (state == undefined || state.replying) {
      return;
    }
    state.replying = true;
    clearTimeout(state.directReplyTimer);
    const peer: connection.NetAddress = { address: remote?.address ?? '', port: remote?.port ?? 0 };
    LLog.debug(TAG, `TCP request from ${peer.address}:${peer.port}: ${requestLine}`);
    // 「方法 路径 版本」是 HTTP；否则整个首行当作路径，照样应答（纯 TCP 客户端也能测）
    const sep: number = requestLine.indexOf(' ');
    const reply: HttpReply = {
      service: SERVICE_NAME,
      proto: 'tcp',
      method: sep > 0 ? requestLine.substring(0, sep) : '',
      path: sep > 0 ? requestLine.substring(sep + 1).trim() : requestLine,
      peer: peer
    };
    await this.sendResponse(client, reply);
    this.forgetClient(client);
    await this.closeQuietly((): Promise<void> => client.close());
  }

  /** 兜底：没读到请求行（对端连上后没发数据，或数据迟迟未到），直接给通用应答；连接由定时器稍后关闭 */
  private async replyDirectly(client: socket.TCPSocketConnection): Promise<void> {
    const state: ConnState | undefined = this.conns.get(client);
    if (state == undefined || state.replying) {
      return;
    }
    state.replying = true;
    const peer: connection.NetAddress = await this.peerWithin(client);
    if (this.conns.get(client) == undefined) {
      return;   // 等待对端地址期间连接已关闭
    }
    LLog.debug(TAG, `TCP reply without request: peer=${peer.address}:${peer.port}`);
    const reply: HttpReply = {
      service: SERVICE_NAME,
      proto: 'tcp',
      method: '',
      path: '',
      peer: peer
    };
    await this.sendResponse(client, reply);
  }

  private async sendResponse(client: socket.TCPSocketConnection, reply: HttpReply): Promise<void> {
    const body: string = JSON.stringify(reply);
    // 应答体是纯 ASCII，字节数即字符数
    const head: string = 'HTTP/1.1 200 OK\r\n' +
      'Content-Type: application/json; charset=utf-8\r\n' +
      `Content-Length: ${body.length}\r\n` +
      'Connection: close\r\n\r\n';
    const sent: boolean = await this.sendWithin(client, head + body);
    LLog.debug(TAG, `TCP replied: sent=${sent} bytes=${body.length}`);
  }

  /** 发送应答，限时等待：超时或失败只记日志，不让一次异常请求拖住服务 */
  private async sendWithin(client: socket.TCPSocketConnection, data: string): Promise<boolean> {
    let timer: number = -1;
    const timeout: Promise<boolean> = new Promise<boolean>((resolve) => {
      timer = setTimeout((): void => {
        resolve(false);
      }, SEND_WAIT_MS);
    });
    const sent: Promise<boolean> = client.send({ data: data }).then((): boolean => {
      return true;
    }).catch((e: BusinessError): boolean => {
      LLog.warn(TAG, `TCP 应答失败: ${e.code} ${e.message}`);
      return false;
    });
    const ok: boolean = await Promise.race([sent, timeout]);
    clearTimeout(timer);
    if (!ok) {
      LLog.warn(TAG, `TCP 应答未在 ${SEND_WAIT_MS}ms 内完成`);
    }
    return ok;
  }

  /** 限时取对端地址：取不到返回空地址，不耽误应答 */
  private async peerWithin(client: socket.TCPSocketConnection): Promise<connection.NetAddress> {
    const unknown: connection.NetAddress = { address: '', port: 0 };
    let timer: number = -1;
    const timeout: Promise<connection.NetAddress> = new Promise<connection.NetAddress>((resolve) => {
      timer = setTimeout((): void => {
        LLog.warn(TAG, `取对端地址超时(${PEER_WAIT_MS}ms)，应答不带对端地址`);
        resolve(unknown);
      }, PEER_WAIT_MS);
    });
    const query: Promise<connection.NetAddress> = client.getRemoteAddress().catch((e: BusinessError): connection.NetAddress => {
      LLog.debug(TAG, `取对端地址失败: ${e.code} ${e.message}`);
      return unknown;
    });
    const peer: connection.NetAddress = await Promise.race([query, timeout]);
    clearTimeout(timer);
    return peer;
  }

  private onUdpMessage(info: socket.SocketMessageInfo): void {
    const bytes: Uint8Array = new Uint8Array(info.message);
    const echo: string = bytesToText(info.message);
    LLog.debug(TAG, `UDP datagram from ${info.remoteInfo.address}:${info.remoteInfo.port}: ${echo}`);
    const reply: UdpReply = {
      service: SERVICE_NAME,
      proto: 'udp',
      echo: echo,
      bytes: bytes.length,
      peer: { address: info.remoteInfo.address, port: info.remoteInfo.port }
    };
    if (this.udp != undefined) {
      this.udp.send({
        data: JSON.stringify(reply),
        // 端口必须在 address 对象里：UDPSendOptions 没有独立的 port 字段，放错位置会报 Invalid argument
        address: { address: info.remoteInfo.address, port: info.remoteInfo.port }
      }).catch((e: BusinessError): void => {
        LLog.warn(TAG, `UDP 应答失败: ${e.code} ${e.message}`);
      });
    }
  }

  private forgetClient(client: socket.TCPSocketConnection): void {
    const state: ConnState | undefined = this.conns.get(client);
    if (state != undefined) {
      clearTimeout(state.directReplyTimer);
      clearTimeout(state.closeTimer);
    }
    this.conns.delete(client);
    const index: number = this.tcpClients.indexOf(client);
    if (index >= 0) {
      this.tcpClients.splice(index, 1);
    }
  }

  private async closeQuietly(action: () => Promise<void>): Promise<void> {
    try {
      await action();
    } catch (e) {
      // 对端可能已先断开，关闭失败不影响整体
    }
  }
}
