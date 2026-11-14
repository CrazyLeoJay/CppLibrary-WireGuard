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
 *
 */

/**
 * VPN 路由/DNS 降级跳过策略（纯函数，LocalUnit 可测，勿引入 @kit.* import）
 *
 * 背景（2026-11-14 应用市场反馈"连接华硕路由器报参数错误"）：华硕开 IPv6 时
 * 导出 AllowedIPs = 0.0.0.0/0, ::/0，而接口 Address 仅 IPv4；系统 create()
 * 要求路由与网关同族，IPv4 网关配不上 ::/0 路由 → 401 参数错误整体失败。
 * 策略：缺同族接口地址的路由段降级跳过（其余流量正常走隧道并告警），
 * 仅当全部路由都被跳过时才整体失败（见 WGConnect.makeVpnConfig）。
 * 连接前由编辑/预览界面用下方判定函数提前向用户告警（见 isIpv6RouteUnmatched*）。
 */
import { IPAddressArea } from './entity/napi_entity';
import { isIpv6Literal } from './ParamsRegex';

/** 路由/DNS 降级跳过统计（kept=成功保留的路由段数） */
export interface RouteSkipSummary {
  kept: number;
  skippedIpv4: number;
  skippedIpv6: number;
  /** DNS 中被过滤的非 IP 条目数（域名等无法下发给系统，否则 create() 401） */
  skippedDns: number;
}

/** 是否存在降级项（有则需向用户告警） */
export function hasRouteSkip(s: RouteSkipSummary): boolean {
  return s.skippedIpv4 > 0 || s.skippedIpv6 > 0 || s.skippedDns > 0;
}

/**
 * 生成用户可读的降级告警文案；无降级返回空串
 * 例：「已跳过 IPv6路由段×1（未配置同族局域网地址，该部分流量不走VPN）」
 */
export function buildRouteSkipWarning(s: RouteSkipSummary): string {
  if (!hasRouteSkip(s)) {
    return '';
  }
  const msgs: string[] = [];
  const skippedRoutes: string[] = [];
  if (s.skippedIpv4 > 0) {
    skippedRoutes.push(`IPv4路由段×${s.skippedIpv4}`);
  }
  if (s.skippedIpv6 > 0) {
    skippedRoutes.push(`IPv6路由段×${s.skippedIpv6}`);
  }
  if (skippedRoutes.length > 0) {
    msgs.push(`已跳过 ${skippedRoutes.join('、')}（未配置同族局域网地址，该部分流量不走VPN）`);
  }
  if (s.skippedDns > 0) {
    msgs.push(`已忽略 ${s.skippedDns} 条非IP的DNS配置`);
  }
  return msgs.join('；');
}

// ===== 连接前提前告警判定（编辑/预览界面用） =====

/** 去掉地址段两端方括号与 CIDR 掩码：[fd00::2]/64 → fd00::2（先剥掩码再剥括号） */
function bareIpLiteral(seg: string): string {
  let s = seg.trim();
  const slash = s.indexOf('/');
  if (slash >= 0) {
    s = s.substring(0, slash);
  }
  if (s.startsWith('[') && s.endsWith(']')) {
    s = s.substring(1, s.length - 1);
  }
  return s;
}

/** 逗号分隔的输入串（局域网IP 或 路由段）中是否含 IPv6 字面量 */
export function containsIpv6InInput(input?: string): boolean {
  if (!input || input.length === 0) {
    return false;
  }
  return input.split(',').some((seg: string) => isIpv6Literal(bareIpLiteral(seg)));
}

/**
 * 编辑页实时告警判定：路由段输入含 IPv6 而接口局域网IP 无 IPv6
 * 命中时连接期这些 IPv6 段将被降级跳过（见 makeVpnConfig）
 */
export function isIpv6RouteUnmatchedByInput(vpnAddressInput?: string, allowedIpsInput?: string): boolean {
  return containsIpv6InInput(allowedIpsInput) && !containsIpv6InInput(vpnAddressInput);
}

/**
 * 预览页告警判定（结构化数据）：任一 Peer 路由段含 IPv6 而接口地址无 IPv6
 */
export function isIpv6RouteUnmatched(vpnIps: IPAddressArea[], peersAllowedIps: IPAddressArea[][]): boolean {
  const hasIpv6Address = vpnIps.some((it: IPAddressArea) => !it.address.isIpv4);
  if (hasIpv6Address) {
    return false;
  }
  return peersAllowedIps.some((peerIps: IPAddressArea[]) =>
    peerIps.some((it: IPAddressArea) => !it.address.isIpv4));
}
