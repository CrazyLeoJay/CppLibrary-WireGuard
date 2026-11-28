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
import { StreamLogThrottle } from '../main/ets/model/StreamLogThrottle';
import { MessageType, StreamDirection, StreamLogMessage } from '../main/ets/model/entity/napi_entity';

/**
 * 流日志限流转发（StreamLogThrottle）单元测试
 *
 * 被测对象为真实源文件 ../main/ets/model/StreamLogThrottle.ets。
 * 背景（2026-11-28 真机抓流）：流日志逐包经 CommonEvent 转发，隧道里约 30 包/秒就触发
 * 系统 CES 限流（与 11-15 的 VEA 被击杀是同一条告警）。消费方只用累计值，最新一条即可。
 */

const INTERVAL = 1000;

/** 被测限流器 + 它发出的日志 */
interface Harness {
  throttle: StreamLogThrottle;
  sent: Array<StreamLogMessage>;
}

function buildHarness(): Harness {
  const sent: Array<StreamLogMessage> = [];
  const throttle = new StreamLogThrottle(INTERVAL, (msg: StreamLogMessage): void => {
    sent.push(msg);
  });
  const harness: Harness = { throttle: throttle, sent: sent };
  return harness;
}

/** 成功的数据包日志：total 落在该方向的累计值上 */
function dataLog(peerIndex: number, direction: StreamDirection, total: number): StreamLogMessage {
  const log: StreamLogMessage = {
    timestamp: 0,
    publicKey: `pk${peerIndex}`,
    peerIndex: peerIndex,
    messageType: MessageType.DATA,
    direction: direction,
    sc: {
      length: 100,
      receiveTotal: direction === StreamDirection.RECEIVE ? total : 0,
      sendTotal: direction === StreamDirection.SEND ? total : 0
    },
    success: true,
    msg: ''
  };
  return log;
}

function handshakeResponseLog(): StreamLogMessage {
  const log: StreamLogMessage = {
    timestamp: 0,
    publicKey: 'pk0',
    peerIndex: 0,
    messageType: MessageType.HANDSHAKE_RESPONSE,
    direction: StreamDirection.RECEIVE,
    sc: { length: 92, receiveTotal: 92, sendTotal: 0 },
    success: true,
    msg: ''
  };
  return log;
}

export default function streamLogThrottleTest() {
  describe('StreamLogThrottle', () => {
    it('首个数据包日志立即发出_无待发', 0, () => {
      const h = buildHarness();
      const wait = h.throttle.offer(dataLog(0, StreamDirection.RECEIVE, 100), 10000);
      expect(h.sent.length).assertEqual(1);
      expect(wait).assertEqual(0);
    });

    it('窗口内的后续数据包日志只暂存_返回距补发的剩余时间', 0, () => {
      const h = buildHarness();
      h.throttle.offer(dataLog(0, StreamDirection.RECEIVE, 100), 10000);
      const wait = h.throttle.offer(dataLog(0, StreamDirection.RECEIVE, 200), 10300);
      const wait2 = h.throttle.offer(dataLog(0, StreamDirection.RECEIVE, 300), 10600);
      expect(h.sent.length).assertEqual(1);
      expect(wait).assertEqual(700);
      expect(wait2).assertEqual(400);
    });

    it('窗口到期后只补发最新一条_累计值不丢', 0, () => {
      const h = buildHarness();
      h.throttle.offer(dataLog(0, StreamDirection.RECEIVE, 100), 10000);
      h.throttle.offer(dataLog(0, StreamDirection.RECEIVE, 200), 10300);
      h.throttle.offer(dataLog(0, StreamDirection.RECEIVE, 300), 10600);
      expect(h.sent.length).assertEqual(1);
      const wait = h.throttle.flush(11000);
      expect(h.sent.length).assertEqual(2);
      expect(h.sent[1].sc.receiveTotal).assertEqual(300);
      expect(wait).assertEqual(0);
    });

    it('窗口未满时补发不发_返回仍需等待的时间', 0, () => {
      const h = buildHarness();
      h.throttle.offer(dataLog(0, StreamDirection.RECEIVE, 100), 10000);
      h.throttle.offer(dataLog(0, StreamDirection.RECEIVE, 200), 10300);
      const wait = h.throttle.flush(10500);
      expect(h.sent.length).assertEqual(1);
      expect(wait).assertEqual(500);
    });

    it('窗口到期后来了新日志_新日志立即发_不再补发旧的暂存', 0, () => {
      const h = buildHarness();
      h.throttle.offer(dataLog(0, StreamDirection.RECEIVE, 100), 10000);
      h.throttle.offer(dataLog(0, StreamDirection.RECEIVE, 200), 10300);
      const wait = h.throttle.offer(dataLog(0, StreamDirection.RECEIVE, 300), 11000);
      expect(h.sent.length).assertEqual(2);
      expect(h.sent[1].sc.receiveTotal).assertEqual(300);
      expect(wait).assertEqual(0);
    });

    it('不同Peer与不同方向各自限流', 0, () => {
      const h = buildHarness();
      h.throttle.offer(dataLog(0, StreamDirection.RECEIVE, 100), 10000);
      h.throttle.offer(dataLog(0, StreamDirection.SEND, 100), 10000);
      h.throttle.offer(dataLog(1, StreamDirection.RECEIVE, 100), 10000);
      expect(h.sent.length).assertEqual(3);
      h.throttle.offer(dataLog(0, StreamDirection.RECEIVE, 200), 10100);
      h.throttle.offer(dataLog(0, StreamDirection.SEND, 200), 10100);
      h.throttle.offer(dataLog(1, StreamDirection.RECEIVE, 200), 10100);
      expect(h.sent.length).assertEqual(3);
    });

    it('握手等非数据包日志立即发_不受窗口影响', 0, () => {
      const h = buildHarness();
      h.throttle.offer(dataLog(0, StreamDirection.RECEIVE, 100), 10000);
      h.throttle.offer(handshakeResponseLog(), 10100);
      expect(h.sent.length).assertEqual(2);
      expect(h.sent[1].messageType).assertEqual(MessageType.HANDSHAKE_RESPONSE);
    });

    it('失败的数据包日志立即发', 0, () => {
      const h = buildHarness();
      h.throttle.offer(dataLog(0, StreamDirection.SEND, 100), 10000);
      const failed = dataLog(0, StreamDirection.SEND, 200);
      failed.success = false;
      h.throttle.offer(failed, 10100);
      expect(h.sent.length).assertEqual(2);
    });

    it('会话结束丢弃暂存日志', 0, () => {
      const h = buildHarness();
      h.throttle.offer(dataLog(0, StreamDirection.RECEIVE, 100), 10000);
      h.throttle.offer(dataLog(0, StreamDirection.RECEIVE, 200), 10300);
      h.throttle.reset();
      expect(h.sent.length).assertEqual(1);
      expect(h.throttle.flush(11000)).assertEqual(0);
      expect(h.sent.length).assertEqual(1);
    });
  });
}
