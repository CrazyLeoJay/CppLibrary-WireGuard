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

import { MessageType, StreamLogMessage } from './entity/napi_entity';

/**
 * 流日志限流转发
 *
 * 背景（2026-11-28 真机抓流）：流日志逐包经 CommonEvent 转发到主进程，隧道里只要有
 * 普通流量（约 30 包/秒）就触发系统 CES 限流——"Too many events have been sent in a
 * short period"，与 11-15 那次 VEA 被击杀是同一条告警。
 *
 * 消费方（健康守护、长时任务通知、主页/预览页）用的都是 sc.receiveTotal/sendTotal
 * （核心按 Peer 维护的累计值），取最新一条即可，中间条不发不丢信息。所以成功的数据包
 * 日志按「Peer + 方向」限流：窗口内只暂存最新一条，窗口结束后补发。握手/异常等低频
 * 日志照旧立即发。
 *
 * 时钟与发送由调用方注入，便于单测；补发时机由调用方按返回值安排定时器。
 *
 * Created on 2026/11/28.
 * @author leojay`fu
 */
export class StreamLogThrottle {
  private readonly intervalMs: number;
  private readonly publish: (msg: StreamLogMessage) => void;
  /** 每个「Peer序号:方向」上一次发出的时刻 */
  private readonly lastPublishAt: Map<string, number> = new Map<string, number>();
  /** 窗口内暂存的最新一条（累计值只增不减，最新一条即可代表窗口内的全部） */
  private readonly pending: Map<string, StreamLogMessage> = new Map<string, StreamLogMessage>();

  constructor(intervalMs: number, publish: (msg: StreamLogMessage) => void) {
    this.intervalMs = intervalMs;
    this.publish = publish;
  }

  /**
   * 收到一条流日志
   *
   * @param msg 流日志
   * @param now 当前时刻（毫秒）
   * @returns 距下一次补发的毫秒数（0 = 没有暂存的日志）
   */
  offer(msg: StreamLogMessage, now: number): number {
    if (msg.messageType !== MessageType.DATA || !msg.success) {
      this.publish(msg);
      return this.nextWait(now);
    }
    const key = `${msg.peerIndex}:${msg.direction}`;
    const last = this.lastPublishAt.get(key);
    if (last === undefined || now - last >= this.intervalMs) {
      this.pending.delete(key); // 暂存的旧日志已被这条更新的取代
      this.send(key, msg, now);
    } else {
      this.pending.set(key, msg);
    }
    return this.nextWait(now);
  }

  /**
   * 补发已满窗口的暂存日志
   *
   * @param now 当前时刻（毫秒）
   * @returns 仍有未满窗口的暂存日志时需要再等的毫秒数，0 = 没有暂存的日志
   */
  flush(now: number): number {
    const keys: Array<string> = [];
    this.pending.forEach((_msg: StreamLogMessage, key: string): void => {
      keys.push(key);
    });
    for (const key of keys) {
      const last = this.lastPublishAt.get(key);
      if (last !== undefined && now - last < this.intervalMs) {
        continue;
      }
      const msg = this.pending.get(key);
      this.pending.delete(key);
      if (msg !== undefined) {
        this.send(key, msg, now);
      }
    }
    return this.nextWait(now);
  }

  /** 会话结束：丢弃暂存的日志 */
  reset(): void {
    this.lastPublishAt.clear();
    this.pending.clear();
  }

  private send(key: string, msg: StreamLogMessage, now: number): void {
    this.lastPublishAt.set(key, now);
    this.publish(msg);
  }

  /** 暂存日志中最早的窗口到期时刻，换算成还需等待的毫秒数 */
  private nextWait(now: number): number {
    let wait = 0;
    this.pending.forEach((_msg: StreamLogMessage, key: string): void => {
      const last = this.lastPublishAt.get(key) ?? 0;
      const remain = this.intervalMs - (now - last);
      if (remain > 0 && (wait === 0 || remain < wait)) {
        wait = remain;
      }
    });
    return wait;
  }
}
