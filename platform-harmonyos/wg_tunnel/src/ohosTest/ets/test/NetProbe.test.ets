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
 * NetProbe：连通性探针服务本机回环自检
 *
 * 被测对象是正式代码里的服务实现 ../../../main/ets/probe/NetProbeServer.ets
 * （设置页「连通性探针」开关控制）。这里只在测试进程里起一份，走 127.0.0.1 验证
 * HTTP 与 UDP 两个接口能收能发——将来 PC 连不上时，据此区分是服务的问题还是路径的
 * 问题。经隧道的真实访问用 tests/netprobe-client.mjs 从 PC 端验证。
 *
 * Created on 2026/11/26.
 * @author leojay`fu
 */
import { describe, it, expect } from '@ohos/hypium';
import { socket } from '@kit.NetworkKit';
import { NetProbeServer, HttpReply, UdpReply, bytesToText } from '../../../main/ets/probe/NetProbeServer';

/** 回环自检的单步超时 */
const STEP_TIMEOUT_MS = 5000;
/** 回环自检里连接后、发送前的等待：给服务端挂消息监听的时间 */
const LISTENER_READY_DELAY_MS = 300;

/** 回环 TCP 客户端：套接字 + 「收到的首段数据」 */
interface LoopbackClient {
  tcp: socket.TCPSocket;
  firstMessage: Promise<string>;
}

function sleep(ms: number): Promise<void> {
  return new Promise<void>((resolve) => setTimeout(resolve, ms));
}

/** 给 Promise 加超时，避免回环自检在对端不应答时挂死 */
function withTimeout<T>(task: Promise<T>, ms: number, what: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer: number = setTimeout((): void => {
      reject(new Error(`${what} 超时 ${ms}ms`));
    }, ms);
    task.then((value: T): void => {
      clearTimeout(timer);
      resolve(value);
    }).catch((e: Error): void => {
      clearTimeout(timer);
      reject(e);
    });
  });
}

/** 连到回环端口。调用方拿到后即可发送，应答从 firstMessage 读取 */
async function connectLoopback(port: number): Promise<LoopbackClient> {
  const tcp: socket.TCPSocket = socket.constructTCPSocketInstance();
  const firstMessage: Promise<string> = new Promise<string>((resolve, reject) => {
    tcp.on('message', (info: socket.SocketMessageInfo) => {
      resolve(bytesToText(info.message));
    });
    tcp.on('error', (e: Error) => {
      reject(e);
    });
  });
  await tcp.connect({
    address: { address: '127.0.0.1', port: port }, timeout: STEP_TIMEOUT_MS
  });
  // 回环没有网络时延：数据会在服务端"连接事件"回调挂上消息监听之前就到达并被丢弃。
  // 等监听挂好再发（跨网络访问有真实时延，不存在这个竞态）
  await sleep(LISTENER_READY_DELAY_MS);
  const client: LoopbackClient = { tcp: tcp, firstMessage: firstMessage };
  return client;
}

/** 关闭回环客户端：服务端应答后已主动断开，这里的关闭失败无所谓 */
async function closeQuietly(tcp: socket.TCPSocket): Promise<void> {
  try {
    await tcp.close();
  } catch (e) {
    // 对端已先关闭
  }
}

export default function netProbeTest() {
  describe('NetProbeTest', () => {
    it('loopback_selfcheck', 0, async () => {
      const server: NetProbeServer = new NetProbeServer();
      await server.start();

      // ---- HTTP：任意请求回 200 JSON ----
      const http: LoopbackClient = await connectLoopback(server.boundTcpPort);
      await http.tcp.send({
        data: 'GET /probe/http HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n'
      });
      const httpText: string = await withTimeout(http.firstMessage, STEP_TIMEOUT_MS, 'HTTP 回环应答');
      expect(httpText.startsWith('HTTP/1.1 200 OK\r\n')).assertTrue();
      const body: string = httpText.substring(httpText.indexOf('\r\n\r\n') + 4);
      const httpJson: HttpReply = JSON.parse(body) as HttpReply;
      expect(httpJson.service).assertEqual('netprobe');
      expect(httpJson.proto).assertEqual('tcp');
      expect(httpJson.method).assertEqual('GET');
      expect(httpJson.path).assertEqual('/probe/http HTTP/1.1');
      expect(httpJson.peer.address).assertEqual('127.0.0.1');
      await closeQuietly(http.tcp);

      // ---- UDP：任意数据报回 JSON ----
      const udp: socket.UDPSocket = socket.constructUDPSocketInstance();
      const udpReply: Promise<string> = new Promise<string>((resolve, reject) => {
        udp.on('message', (info: socket.SocketMessageInfo) => {
          resolve(bytesToText(info.message));
        });
        udp.on('error', (e: Error) => {
          reject(e);
        });
      });
      await udp.bind({ address: '127.0.0.1', port: 0 });
      // 端口写在 address 对象里（UDPSendOptions 没有独立的 port 字段）
      await udp.send({ data: 'ping-udp', address: { address: '127.0.0.1', port: server.boundUdpPort } });
      const udpText: string = (await withTimeout(udpReply, STEP_TIMEOUT_MS, 'UDP 回环应答')).trim();
      const udpJson: UdpReply = JSON.parse(udpText) as UdpReply;
      expect(udpJson.service).assertEqual('netprobe');
      expect(udpJson.proto).assertEqual('udp');
      expect(udpJson.echo).assertEqual('ping-udp');
      expect(udpJson.bytes).assertEqual(8);
      // 服务端回报的对端：回环地址 + 本客户端绑定到的临时端口
      expect(udpJson.peer.address).assertEqual('127.0.0.1');
      expect(udpJson.peer.port > 0).assertTrue();
      await udp.close();

      await server.stop();
    });
  });
}
