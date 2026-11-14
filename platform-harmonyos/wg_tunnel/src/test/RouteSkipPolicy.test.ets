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
import { RouteSkipSummary, hasRouteSkip, buildRouteSkipWarning } from '../main/ets/model/RouteSkipPolicy';
import { isIpLiteral } from '../main/ets/model/ParamsRegex';

/**
 * VPN路由/DNS降级跳过策略单元测试
 *
 * 背景（2026-11-14 应用市场反馈"连接华硕路由器报参数错误"）：华硕开IPv6导出
 * AllowedIPs=0.0.0.0/0,::/0 而接口Address仅IPv4，系统create()要求路由与网关
 * 同族，旧版把IPv4地址当::/0网关 → 401参数错误整体连不上。修复=缺同族地址的
 * 路由段降级跳过+告警放行；本文件锁死告警文案与判定的语义。
 */

function summary(kept: number, v4: number, v6: number, dns: number): RouteSkipSummary {
  return { kept: kept, skippedIpv4: v4, skippedIpv6: v6, skippedDns: dns };
}

export default function routeSkipPolicyTest() {
  describe('RouteSkipPolicy', () => {
    // ===== hasRouteSkip =====

    it('全零无降级', 0, () => {
      expect(hasRouteSkip(summary(3, 0, 0, 0))).assertFalse();
    });

    it('仅v6路由被跳过_华硕场景', 0, () => {
      // AllowedIPs=0.0.0.0/0,::/0 且接口仅IPv4：保留v4、跳过v6
      expect(hasRouteSkip(summary(1, 0, 1, 0))).assertTrue();
    });

    it('仅DNS被过滤', 0, () => {
      expect(hasRouteSkip(summary(2, 0, 0, 1))).assertTrue();
    });

    // ===== buildRouteSkipWarning =====

    it('无降级返回空串', 0, () => {
      expect(buildRouteSkipWarning(summary(2, 0, 0, 0))).assertEqual('');
    });

    it('跳过v6路由段_文案含族与数量与原因', 0, () => {
      const msg = buildRouteSkipWarning(summary(1, 0, 1, 0));
      expect(msg.includes('IPv6路由段×1')).assertTrue();
      expect(msg.includes('未配置同族局域网地址')).assertTrue();
      expect(msg.includes('不走VPN')).assertTrue();
      expect(msg.includes('IPv4')).assertFalse();
    });

    it('跳过v4与v6路由段_两族并列', 0, () => {
      const msg = buildRouteSkipWarning(summary(0, 2, 1, 0));
      expect(msg.includes('IPv4路由段×2')).assertTrue();
      expect(msg.includes('IPv6路由段×1')).assertTrue();
      expect(msg.indexOf('IPv4路由段×2')).assertLess(msg.indexOf('IPv6路由段×1'));
    });

    it('仅DNS过滤_文案不含路由语义', 0, () => {
      const msg = buildRouteSkipWarning(summary(2, 0, 0, 3));
      expect(msg.includes('非IP的DNS配置')).assertTrue();
      expect(msg.includes('路由段')).assertFalse();
    });

    it('路由与DNS同时降级_分号分隔两段', 0, () => {
      const msg = buildRouteSkipWarning(summary(1, 0, 2, 1));
      expect(msg.includes('；')).assertTrue();
      expect(msg.includes('IPv6路由段×2')).assertTrue();
      expect(msg.includes('非IP的DNS配置')).assertTrue();
    });

    // ===== isIpLiteral（DNS下发前过滤） =====

    it('IP字面量判定_v4与v6合法', 0, () => {
      expect(isIpLiteral('192.168.50.1')).assertTrue();
      expect(isIpLiteral('10.0.0.2')).assertTrue();
      expect(isIpLiteral('fd00::53')).assertTrue();
      expect(isIpLiteral('240e:56::8888')).assertTrue();
    });

    it('IP字面量判定_域名与非法串拒绝', 0, () => {
      expect(isIpLiteral('router.internal.example.com')).assertFalse();
      expect(isIpLiteral('192.168.50.1:53')).assertFalse();
      expect(isIpLiteral('999.999.999.999')).assertFalse();
      expect(isIpLiteral('')).assertFalse();
    });
  });
}
