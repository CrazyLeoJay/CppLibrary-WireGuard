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
import { RouteSkipSummary, hasRouteSkip, buildRouteSkipWarning, containsIpv6InInput, isIpv6RouteUnmatchedByInput, isIpv6RouteUnmatched } from '../main/ets/model/RouteSkipPolicy';
import { isIpLiteral } from '../main/ets/model/ParamsRegex';
import { IPAddressArea } from '../main/ets/model/entity/napi_entity';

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

  describe('IPv6缺同族提前告警判定', () => {
    // ===== containsIpv6InInput =====

    it('输入串含IPv6_全零与ULA与方括号与掩码', 0, () => {
      expect(containsIpv6InInput('::/0')).assertTrue();
      expect(containsIpv6InInput('0.0.0.0/0,::/0')).assertTrue();
      expect(containsIpv6InInput('fd00::/8')).assertTrue();
      expect(containsIpv6InInput('[fd00::2]/64')).assertTrue();
      expect(containsIpv6InInput('10.0.0.2/24, 240e:56::8888')).assertTrue();
    });

    it('输入串不含IPv6_纯v4与空与非法', 0, () => {
      expect(containsIpv6InInput('0.0.0.0/0')).assertFalse();
      expect(containsIpv6InInput('10.0.0.2/24,192.168.1.0/24')).assertFalse();
      expect(containsIpv6InInput('')).assertFalse();
      expect(containsIpv6InInput(undefined)).assertFalse();
      expect(containsIpv6InInput('abc,999.1.1.1')).assertFalse();
    });

    // ===== isIpv6RouteUnmatchedByInput（编辑页实时告警） =====

    it('编辑页_华硕场景_路由含v6接口纯v4_告警', 0, () => {
      expect(isIpv6RouteUnmatchedByInput('10.10.10.2/24', '0.0.0.0/0,::/0')).assertTrue();
    });

    it('编辑页_接口双栈_不告警', 0, () => {
      expect(isIpv6RouteUnmatchedByInput('10.0.0.2/24, fd00::2/64', '0.0.0.0/0,::/0')).assertFalse();
    });

    it('编辑页_路由纯v4_不告警', 0, () => {
      expect(isIpv6RouteUnmatchedByInput('10.10.10.2/24', '0.0.0.0/0')).assertFalse();
    });

    it('编辑页_接口为空或输入为空_不误报', 0, () => {
      expect(isIpv6RouteUnmatchedByInput(undefined, '0.0.0.0/0')).assertFalse();
      expect(isIpv6RouteUnmatchedByInput('10.0.0.2/24', undefined)).assertFalse();
    });

    // ===== isIpv6RouteUnmatched（预览页结构化判定） =====

    it('预览页_路由v6接口纯v4_告警', 0, () => {
      const vpnIps: IPAddressArea[] = [area('10.10.10.2', true)];
      const peers: IPAddressArea[][] = [[area('0.0.0.0', true), area('::', false)]];
      expect(isIpv6RouteUnmatched(vpnIps, peers)).assertTrue();
    });

    it('预览页_双栈接口_不告警', 0, () => {
      const vpnIps: IPAddressArea[] = [area('10.0.0.2', true), area('fd00::2', false)];
      const peers: IPAddressArea[][] = [[area('::', false)]];
      expect(isIpv6RouteUnmatched(vpnIps, peers)).assertFalse();
    });

    it('预览页_多Peer任一含v6即告警_空peers不告警', 0, () => {
      const vpnIps: IPAddressArea[] = [area('10.0.0.2', true)];
      const peersMixed: IPAddressArea[][] = [[area('10.0.0.0', true)], [area('fd00::', false)]];
      expect(isIpv6RouteUnmatched(vpnIps, peersMixed)).assertTrue();
      expect(isIpv6RouteUnmatched(vpnIps, [])).assertFalse();
    });
  });
}

/** 构造 IPAddressArea 测试数据 */
function area(ip: string, isIpv4: boolean): IPAddressArea {
  return { address: { ip: ip, isIpv4: isIpv4 }, cidr: -1 };
}
