#!/usr/bin/env node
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
 * NetProbe 客户端：经指定地址访问手机上的连通性探针服务（HTTP + UDP），
 * 验证「能否主动访问手机上的服务」。
 *
 * 手机端服务见 wg_tunnel/src/main/ets/probe/NetProbeServer.ets，是应用的正式功能：
 * 在应用「设置 → 连通性探针」里打开开关后运行。本脚本只负责访问与判读，
 * 零依赖（Node >= 18）。
 *
 * 用法：
 *   node netprobe-client.mjs <地址> [--tcp-port 18080] [--udp-port 18081]
 *                              [--timeout 5000] [--count 1] [--wait-ready 0] [--json]
 *
 *   --count N     每种接口重复 N 次（观察稳定性）
 *   --wait-ready  先轮询等 HTTP 端口可连（最长 N 毫秒），再开始测试
 *   --json        以 JSON 输出结果
 *
 * 退出码：0 = HTTP 与 UDP 全部成功；1 = 任一失败；2 = 参数错误
 *
 * 结果怎么读：服务端会回报它在连接上看到的对端地址——
 *   peer  = 手机看到的请求来源。经 WireGuard 服务端 masquerade 时是服务端的隧道地址
 *           （如 10.3.4.1），与 PC 自己的出口地址不同，说明请求确实穿过了隧道；
 *           若等于 PC 的出口地址，说明是直达（例如直接连了手机的局域网地址）。
 *           服务端没有返回对端地址时（显示「无法判读路径」），路径看另一个接口的结果。
 *
 * Created on 2026/11/26.
 * @author leojay`fu
 */
import net from 'node:net';
import dgram from 'node:dgram';
import { performance } from 'node:perf_hooks';

const DEFAULT_TCP_PORT = 18080;
const DEFAULT_UDP_PORT = 18081;
const DEFAULT_TIMEOUT_MS = 5000;

function usage(stream) {
  stream.write('用法: node netprobe-client.mjs <地址> [--tcp-port 18080] [--udp-port 18081] ' +
    '[--timeout 5000] [--count 1] [--wait-ready 0] [--json]\n');
}

function parseArgs(argv) {
  const opts = {
    target: '', tcpPort: DEFAULT_TCP_PORT, udpPort: DEFAULT_UDP_PORT, timeout: DEFAULT_TIMEOUT_MS,
    count: 1, waitReady: 0, json: false
  };
  const numeric = { '--tcp-port': 'tcpPort', '--udp-port': 'udpPort', '--timeout': 'timeout', '--count': 'count', '--wait-ready': 'waitReady' };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--json') {
      opts.json = true;
    } else if (arg === '-h' || arg === '--help') {
      usage(process.stdout);
      process.exit(0);
    } else if (numeric[arg] != undefined) {
      const value = Number(argv[++i]);
      if (!Number.isInteger(value) || value < 0) {
        throw new Error(`${arg} 需要一个非负整数`);
      }
      opts[numeric[arg]] = value;
    } else if (arg.startsWith('-')) {
      throw new Error(`未知参数: ${arg}`);
    } else if (opts.target === '') {
      opts.target = arg;
    } else {
      throw new Error(`多余的位置参数: ${arg}`);
    }
  }
  if (opts.target === '') {
    throw new Error('缺少目标地址');
  }
  if (opts.count < 1) {
    throw new Error('--count 至少为 1');
  }
  if (opts.timeout < 1) {
    throw new Error('--timeout 至少为 1 毫秒');
  }
  return opts;
}

class TimeoutError extends Error {
  constructor(what, ms) {
    super(`${what}超时（${ms}ms）`);
    this.name = 'TimeoutError';
  }
}

/** 收齐一个 HTTP 应答（头 + Content-Length 指定的正文）即算完整，不必等对端关闭 */
function isCompleteResponse(buffer) {
  const split = buffer.indexOf('\r\n\r\n');
  if (split < 0) {
    return false;
  }
  const head = buffer.subarray(0, split).toString('latin1');
  const match = /content-length:\s*(\d+)/i.exec(head);
  if (!match) {
    return false;
  }
  return buffer.length - (split + 4) >= Number(match[1]);
}

/** TCP：连上后发送一段数据，收齐 HTTP 应答或连接对端关闭为止 */
function tcpExchange(host, port, payload, timeoutMs) {
  return new Promise((resolve, reject) => {
    const startedAt = performance.now();
    const socket = net.createConnection({ host, port });
    const chunks = [];
    let done = false;
    const finish = (err, value) => {
      if (done) {
        return;
      }
      done = true;
      socket.destroy();
      if (err) {
        reject(err);
      } else {
        resolve(value);
      }
    };
    socket.setNoDelay(true);
    socket.setTimeout(timeoutMs, () => finish(new TimeoutError('TCP ', timeoutMs)));
    socket.on('error', (err) => finish(err));
    socket.on('connect', () => {
      socket.write(payload);
    });
    socket.on('data', (chunk) => {
      chunks.push(chunk);
      const all = Buffer.concat(chunks);
      if (isCompleteResponse(all)) {
        finish(null, { data: all, ms: performance.now() - startedAt, local: socket.localAddress });
      }
    });
    socket.on('end', () => finish(null, { data: Buffer.concat(chunks), ms: performance.now() - startedAt, local: socket.localAddress }));
    socket.on('close', () => finish(new Error('TCP 连接被关闭但没有收到完整应答')));
  });
}

function parseHttp(raw) {
  const text = raw.toString('utf8');
  const split = text.indexOf('\r\n\r\n');
  const head = split >= 0 ? text.slice(0, split) : text;
  const body = split >= 0 ? text.slice(split + 4) : '';
  const lines = head.split('\r\n');
  const [version, status, ...rest] = lines[0].split(' ');
  return { version, status: Number(status), reason: rest.join(' '), head, body };
}

async function httpProbe(target, port, timeoutMs) {
  const raw = await tcpExchange(target, port,
    `GET /probe/http HTTP/1.1\r\nHost: ${target}\r\nConnection: close\r\n\r\n`, timeoutMs);
  const http = parseHttp(raw.data);
  let body = null;
  try {
    body = JSON.parse(http.body);
  } catch {
    // 非 JSON 应答原样保留
  }
  return { ok: http.status === 200 && body != null && body.service === 'netprobe', ms: raw.ms, pcLocal: raw.local,
    status: http.status, reason: http.reason, body, text: http.body };
}

function udpExchange(host, port, payload, timeoutMs) {
  return new Promise((resolve, reject) => {
    const socket = dgram.createSocket('udp4');
    const startedAt = performance.now();
    let done = false;
    let pcLocal = undefined;
    const finish = (err, value) => {
      if (done) {
        return;
      }
      done = true;
      try {
        socket.close();
      } catch {
        // 尚未绑定或已关闭时关闭失败无所谓
      }
      if (err) {
        reject(err);
      } else {
        resolve({ ...value, pcLocal });
      }
    };
    socket.once('error', (err) => finish(err));
    socket.on('message', (message, rinfo) => {
      const text = message.toString('utf8');
      let body = null;
      try {
        body = JSON.parse(text);
      } catch {
        // 非 JSON 应答原样保留
      }
      finish(null, { ok: body != null && body.service === 'netprobe', ms: performance.now() - startedAt,
        from: `${rinfo.address}:${rinfo.port}`, body, text });
    });
    // 先 connect 再发：未绑定的 UDP socket 本地地址是通配的 0.0.0.0，
    // connect 后内核已按路由选定到该目的地的源地址，读到的才是 PC 的真实出口地址
    socket.connect(port, host, () => {
      pcLocal = socket.address().address;
      socket.send(Buffer.from(payload), (err) => {
        if (err) {
          finish(err);
        }
      });
    });
    setTimeout(() => finish(new TimeoutError('UDP ', timeoutMs)), timeoutMs);
  });
}

/** 仅探测 TCP 端口是否可连（不发送数据） */
function tcpReachable(host, port, timeoutMs) {
  return new Promise((resolve) => {
    const socket = net.createConnection({ host, port });
    const done = (value) => {
      socket.destroy();
      resolve(value);
    };
    socket.setTimeout(timeoutMs, () => done(false));
    socket.once('error', () => done(false));
    socket.once('connect', () => done(true));
  });
}

async function waitReady(target, port, maxMs) {
  const deadline = Date.now() + maxMs;
  while (Date.now() <= deadline) {
    if (await tcpReachable(target, port, 800)) {
      // 端口通了但服务端可能还在挂消息监听，稍等再正式访问
      await new Promise((resolve) => setTimeout(resolve, 400));
      return true;
    }
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  return false;
}

function describe(result) {
  if (!result.ok || result.body == null) {
    return `失败: ${result.text ? result.text.slice(0, 120) : '无有效应答'}`;
  }
  const peer = result.body.peer ?? {};
  const lines = [`服务端看到 peer=${peer.address}:${peer.port}`];
  if (result.body.path) {
    lines.push(`path: ${result.body.path}`);
  }
  if (result.body.echo !== undefined) {
    lines.push(`echo: ${JSON.stringify(result.body.echo)}`);
  }
  if (typeof peer.address !== 'string' || peer.address === '') {
    lines.push('服务端没有返回对端地址，无法判读路径');
  } else if (peer.address !== result.pcLocal) {
    lines.push('请求来源与 PC 出口地址不同：经过了中转/伪装（走 WireGuard 隧道）');
  } else {
    lines.push('请求来源就是 PC 自己的地址：直达，未经隧道');
  }
  return lines.join('\n        ');
}

function errorText(err) {
  return err instanceof Error ? `${err.name}: ${err.message}` : String(err);
}

async function run(opts) {
  const report = { target: opts.target, tcpPort: opts.tcpPort, udpPort: opts.udpPort, http: [], udp: [] };
  const say = (line) => {
    if (!opts.json) {
      console.log(line);
    }
  };
  if (opts.waitReady > 0) {
    say(`[WAIT] 等 ${opts.target}:${opts.tcpPort} 就绪（最长 ${opts.waitReady}ms）...`);
    if (!(await waitReady(opts.target, opts.tcpPort, opts.waitReady))) {
      report.ready = false;
      say('[FAIL] HTTP 端口在限定时间内没有就绪');
      return report;
    }
    report.ready = true;
  }

  for (let i = 1; i <= opts.count; i++) {
    const suffix = opts.count > 1 ? ` (${i}/${opts.count})` : '';
    // HTTP（TCP）
    try {
      const result = await httpProbe(opts.target, opts.tcpPort, opts.timeout);
      report.http.push(result);
      say(`[HTTP] GET /probe/http${suffix} ${result.ok ? 'OK' : 'FAIL'} ${result.ms.toFixed(0)}ms  ` +
        `HTTP ${result.status} ${result.reason}`);
      say(`        ${describe(result)}`);
    } catch (err) {
      report.http.push({ ok: false, error: errorText(err) });
      say(`[HTTP] GET /probe/http${suffix} FAIL  ${errorText(err)}`);
    }
    // UDP
    try {
      const payload = `ping-${i}-${Date.now()}`;
      const result = await udpExchange(opts.target, opts.udpPort, payload, opts.timeout);
      report.udp.push(result);
      const echoed = result.ok && result.body.echo === payload;
      say(`[UDP ] ${opts.udpPort}${suffix} ${echoed ? 'OK' : 'FAIL'} ${result.ms.toFixed(0)}ms`);
      say(`        ${describe(result)}`);
    } catch (err) {
      report.udp.push({ ok: false, error: errorText(err) });
      say(`[UDP ] ${opts.udpPort}${suffix} FAIL  ${errorText(err)}`);
    }
  }

  report.pass = report.http.length > 0 && report.udp.length > 0 &&
    report.http.every((item) => item.ok) && report.udp.every((item) => item.ok);
  return report;
}

async function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    usage(process.stderr);
    console.error(err.message);
    process.exit(2);
  }
  const report = await run(opts);
  if (opts.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`[SUM ] http=${report.http.length} udp=${report.udp.length} => ${report.pass ? '全部成功' : '存在失败'}`);
  }
  process.exit(report.pass ? 0 : 1);
}

main();
