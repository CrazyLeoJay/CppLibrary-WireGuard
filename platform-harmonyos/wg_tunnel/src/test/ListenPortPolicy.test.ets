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
import {
  isValidPort, resolveListenPort, shouldRecordPort, buildPortFallbackMessage, parseFreshPort
} from '../main/ets/model/ListenPortPolicy';
import { isResumeStall, RESUME_TICK_MS, RESUME_STALL_MS } from '../main/ets/model/ProcessResumePolicy';

/**
 * 本端端口策略 / 进程冻结恢复判定 单元测试
 *
 * 背景（2026-11-25 真机排查）：每次换 socket 都换一个 UDP 端口，服务端记录的 peer
 * 端点随之失效，无法被动连入。改为记录首次连接端口并在同一端口恢复 socket；
 * swapSocket 只用于进程冻结恢复。本文件锁死端口选择与停摆判定的语义。
 */

export default function listenPortPolicyTest() {
  describe('ListenPortPolicy', () => {
    describe('isValidPort', () => {
      it('1和65535合法', 0, () => {
        expect(isValidPort(1)).assertTrue();
        expect(isValidPort(65535)).assertTrue();
      });

      it('0_负数_超界_小数_空均不合法', 0, () => {
        expect(isValidPort(0)).assertFalse();
        expect(isValidPort(-1)).assertFalse();
        expect(isValidPort(65536)).assertFalse();
        expect(isValidPort(51820.5)).assertFalse();
        expect(isValidPort(undefined)).assertFalse();
      });
    });

    describe('resolveListenPort', () => {
      it('无记录无配置_交给系统分配', 0, () => {
        expect(resolveListenPort(undefined, undefined) === undefined).assertTrue();
        expect(resolveListenPort(0, 0) === undefined).assertTrue();
      });

      it('无记录_用配置的监听端口', 0, () => {
        expect(resolveListenPort(undefined, 51820)).assertEqual(51820);
      });

      it('有记录_沿用首次连接端口', 0, () => {
        // 非手动重建/进程重启：socket 在同一端口恢复
        expect(resolveListenPort(40123, undefined)).assertEqual(40123);
      });

      it('记录优先于配置端口', 0, () => {
        // 配置端口 51820 首次连接时被占用，已退让到 53000 并记录；
        // 重建时不该再去撞那个被占用的端口
        expect(resolveListenPort(53000, 51820)).assertEqual(53000);
      });

      it('记录非法_回退配置端口', 0, () => {
        expect(resolveListenPort(0, 51820)).assertEqual(51820);
        expect(resolveListenPort(70000, 51820)).assertEqual(51820);
        expect(resolveListenPort(NaN, 51820)).assertEqual(51820);
      });
    });

    describe('shouldRecordPort', () => {
      it('首次记录', 0, () => {
        expect(shouldRecordPort(undefined, 40123)).assertTrue();
      });

      it('端口未变不重写', 0, () => {
        expect(shouldRecordPort(40123, 40123)).assertFalse();
      });

      it('端口被占用后切换_改记录', 0, () => {
        expect(shouldRecordPort(40123, 40124)).assertTrue();
      });
    });

    describe('buildPortFallbackMessage', () => {
      it('实际端口与请求端口不同_提示被占用', 0, () => {
        expect(buildPortFallbackMessage(51820, 53000)).assertEqual('监听端口 51820 被占用，已改用 53000');
      });

      it('请求端口即实际端口_不提示', 0, () => {
        expect(buildPortFallbackMessage(51820, 51820)).assertEqual('');
      });

      it('请求端口为空_系统分配无从比较_不提示', 0, () => {
        expect(buildPortFallbackMessage(undefined, 40123)).assertEqual('');
        expect(buildPortFallbackMessage(0, 40123)).assertEqual('');
      });

      it('实际端口非法_不提示', 0, () => {
        expect(buildPortFallbackMessage(51820, 0)).assertEqual('');
      });
    });

    describe('parseFreshPort', () => {
      it('布尔_数字_字符串的真值都识别为手动开启', 0, () => {
        expect(parseFreshPort(true)).assertTrue();
        expect(parseFreshPort(1)).assertTrue();
        expect(parseFreshPort('true')).assertTrue();
        expect(parseFreshPort('1')).assertTrue();
      });

      it('假值与空值不是手动开启', 0, () => {
        expect(parseFreshPort(false)).assertFalse();
        expect(parseFreshPort(0)).assertFalse();
        expect(parseFreshPort('false')).assertFalse();
        expect(parseFreshPort('')).assertFalse();
        expect(parseFreshPort(undefined)).assertFalse();
      });
    });
  });

  describe('ProcessResumePolicy', () => {
    const base: number = 10000000;

    it('首次tick只建基线_不判停摆', 0, () => {
      expect(isResumeStall(undefined, base)).assertFalse();
    });

    it('当前时刻缺失_不判停摆', 0, () => {
      expect(isResumeStall(base, undefined)).assertFalse();
    });

    it('正常tick间隔不判停摆', 0, () => {
      // 5s 的 tick 偶有调度抖动也远到不了阈值
      expect(isResumeStall(base, base + RESUME_TICK_MS)).assertFalse();
      expect(isResumeStall(base, base + RESUME_TICK_MS + 800)).assertFalse();
    });

    it('跳变恰好达到阈值判停摆', 0, () => {
      expect(isResumeStall(base, base + RESUME_STALL_MS)).assertTrue();
    });

    it('跳变差一毫秒不足阈值不判停摆', 0, () => {
      expect(isResumeStall(base, base + RESUME_STALL_MS - 1)).assertFalse();
    });

    it('长时间冻结判停摆', 0, () => {
      expect(isResumeStall(base, base + 3600000)).assertTrue();
    });
  });
}
