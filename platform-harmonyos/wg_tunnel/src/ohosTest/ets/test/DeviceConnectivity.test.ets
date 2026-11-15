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
import { describe, it, expect } from '@ohos/hypium';
import socket from '@ohos.net.socket';
import connection from '@ohos.net.connection';
import native from 'libwg_tunnel.so';
import { DeviceRegisterConfig, StreamLogMessage, MessageType, StreamDirection }
  from '../../../main/ets/model/entity/napi_entity';

/**
 * ArkTS WireGuardDevice（napi 实例）真实服务端连通性测试（协议层）
 *
 * 模拟器无 VPN 服务（无法 create VPN 拿真实 tun fd），tun fd 用普通 UDP socket
 * 模拟（bind 后 getSocketFd）：Device 的 tun 读线程 read(fd) 阻塞等待出站数据，
 * 与真实 TUN fd 行为一致；握手由心跳线程对未就绪 Peer 主动发起
 * （keepaliveInterval=15s），不依赖写入触发。
 *
 * 验证链路（全部真实组件）：napi WireGuardDevice 构造 → initVpn（UDP socket，
 * 模拟器无 VPN protect 跳过）→ start(模拟 tun fd) → 心跳发起 Noise 握手 →
 * 服务端回 handshake response → streamLog 断言成功。
 * 说明：数据面回包依赖 tun 写（未连接 UDP fd write 会失败），本用例只验证
 * 「程序能否正常访问 WireGuard 服务」的握手连通性。
 *
 * ⚠️ 依赖真实服务端在线 + 环境到服务端网络可达。注意：DevEco 模拟器是
 * IPv4-only NAT（10.0.2.x，无 IPv6 路由）——对 IPv6 endpoint 的预期结果是
 * 握手超时（网络不可达），真机（有 IPv6）才能连 v6-only 服务器。
 * 验证完成后按需把 CONNECTIVITY_ENABLED 置回 false，保持 ohosTest 全量绿。
 */

// ===== 连接参数（按需修改；验证后 ENABLED 置回 false） =====
const CONNECTIVITY_ENABLED = true;
// 服务端地址运行时解析 DDNS 域名（家宽 IPv6 前缀重拨会变，硬编码必过期：
// 曾因 9740 前缀过期导致本用例必失败，DDNS 实际已指向 a050 前缀）
const SERVER_ENDPOINT_DOMAIN = 'leojay.synology.me';
const SERVER_ENDPOINT_PORT = 51820;
const CLIENT_PRIVATE_KEY = 'MPsNSlpKkbGut9MQcMC7BK+lN6Fi0FMEqKv3uPf/gn4=';
const SERVER_PUBLIC_KEY = 'tF5CRf7H617jkebpS4IsMjpV8gfWbOsJ8cGYZzp6K3Q=';

const TAG = 'DeviceConnect';

function sleep(ms: number): Promise<void> {
  return new Promise<void>((resolve) => setTimeout(resolve, ms));
}

export default function deviceConnectivityTest() {
  describe('DeviceConnectivityTest', () => {
    it('arkts_device_connect_server', 0, async () => {
      if (!CONNECTIVITY_ENABLED) {
        console.info(`${TAG} [SKIP] 连通性测试未启用（CONNECTIVITY_ENABLED=false，依赖真实服务端）`);
        return;
      }

      // 1. 运行时解析服务端地址（优先 IPv6；无 v6 出口的环境降级 v4）。
      //    按地址内容判族（含':'为v6、含'.'为v4），不依赖 NetAddress.family——
      //    family 字段实测语义为 1=IPv4/2=IPv6（见 DnsResolve.ets 注释），易踩反
      let serverIp = '';
      let serverIsIpv4 = false;
      const addresses: Array<connection.NetAddress> =
        await connection.getAddressesByName(SERVER_ENDPOINT_DOMAIN);
      const ipv6 = addresses.find((a: connection.NetAddress) => a.address.includes(':'));
      const ipv4 = addresses.find((a: connection.NetAddress) =>
        a.address.includes('.') && !a.address.includes(':'));
      if (ipv6?.address) {
        serverIp = ipv6.address;
      } else if (ipv4?.address) {
        serverIp = ipv4.address;
        serverIsIpv4 = true;
      }
      console.info(`${TAG} ${SERVER_ENDPOINT_DOMAIN} 解析=${serverIp || '无'}（v6优先，按内容判族）`);
      if (!serverIp) {
        console.info(`${TAG} [SKIP] 域名无可用解析（v6/v4 均无），跳过连通性断言`);
        return;
      }

      // 2. 构造 DeviceRegisterConfig（napi WireGuardDevice 构造入参）
      const config: DeviceRegisterConfig = {
        device: {
          deviceName: 'arkts-connectivity-test',
          privateKey: CLIENT_PRIVATE_KEY,
        },
        peers: [{
          publicKey: SERVER_PUBLIC_KEY,
          endpoint: {
            address: { ip: serverIp, isIpv4: serverIsIpv4 },
            port: SERVER_ENDPOINT_PORT,
          },
          allowedIps: [{ address: { ip: '10.0.0.0', isIpv4: true }, cidr: 24 }],
          keepaliveInterval: 15,
        }],
      };
      const device = new native.WireGuardDevice(config);

      // 2. 流日志监听：握手成功 = HANDSHAKE_RESPONSE + RECEIVE + success
      let handshakeOk = false;
      let streamEvents = 0;
      const streamListener = (msg: StreamLogMessage): void => {
        streamEvents += 1;
        if (msg.messageType === MessageType.HANDSHAKE_RESPONSE
          && msg.direction === StreamDirection.RECEIVE && msg.success) {
          handshakeOk = true;
        }
      };
      // 注意：napi 实现未返回 Promise（.d.ts 声明 async 与胶水实现不符），直接调用
      device.setStreamLogListener(streamListener);

      // 3. 初始化 UDP socket（protect 回调空实现——模拟器无 VPN 服务无需 protect）
      const sockFd = await device.initVpn((fd: number) => {
        console.info(`${TAG} socket fd=${fd}（protect 跳过）`);
      });
      console.info(`${TAG} initVpn 完成 socket fd=${sockFd}`);

      // 4. 模拟 VPN 网卡 fd：UDP socket bind（可阻塞 read，tun 读线程等待出站数据）
      const tunSock = socket.constructUDPSocketInstance();
      await tunSock.bind({ address: '127.0.0.1', port: 41234 });
      const tunFd = await tunSock.getSocketFd();
      console.info(`${TAG} 模拟网卡 fd=${tunFd}（udp 127.0.0.1:41234）`);

      // 5. 启动设备（socket 读写线程 + tun 读线程 + 心跳）
      await device.start(tunFd);
      console.info(`${TAG} device 已启动，等待心跳发起握手（keepalive=15s）...`);

      // 6. 等待握手响应（最多 60s：心跳周期 15s × 若干次重试）
      for (let i = 0; i < 600 && !handshakeOk; i++) {
        await sleep(100);
      }
      console.info(`${TAG} [结果] stream事件=${streamEvents}，握手=${handshakeOk ? '成功' : '未完成'}`);
      if (!handshakeOk) {
        console.info(`${TAG} [诊断] 请检查：服务端在线？客户端公钥已注册？` +
          `本环境到 ${serverIp}（${SERVER_ENDPOINT_DOMAIN} 解析）可达？服务端公钥与本客户端密钥对匹配？`);
      }
      expect(handshakeOk).assertTrue();

      // 7. 清理
      await device.close();
      tunSock.close();
    });
  });
}
