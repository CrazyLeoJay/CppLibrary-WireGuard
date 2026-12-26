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

import native from 'libwg_tunnel.so';
import { WgStrings } from './WgStrings';
import { connection } from '@kit.NetworkKit';
import { DnsResolveMode, DnsScope, WebSitePoint } from '../model/entity/napi_entity';
import { LLog } from './LLog';

const TAG = "DNS解析"

/**
 * 使用 HarmonyOS 系统 connection.getAddressesByName 解析域名
 * 返回所有IP地址，通过 NetAddress.family 手动过滤：1=IPv4, 2=IPv6
 * 注：getAddressesByName 从 API 8+ 支持，NetAddress.family 同样是旧API
 *
 * @param domain 域名
 * @param wantIpv6 是否需要IPv6地址
 * @returns 全部解析结果（纯IP，不带方括号，按系统返回顺序）
 * @throws 解析失败抛出异常
 */
export async function systemDnsResolveAll(domain: string, wantIpv6: boolean): Promise<string[]> {
  const allAddresses = await connection.getAddressesByName(domain);
  LLog.info(TAG, `systemDnsResolveAll: domain=${domain}, wantIpv6=${wantIpv6}, allResults=${JSON.stringify(allAddresses)}`)
  // 按 family 过滤：1=IPv4, 2=IPv6
  const filtered = allAddresses.filter(it => wantIpv6 ? it.family === 2 : it.family === 1)
    .map(it => it.address);
  if (!filtered || filtered.length === 0) {
    throw new Error(`域名解析失败: ${domain} 无${wantIpv6 ? 'IPv6' : 'IPv4'}地址`);
  }
  return filtered;
}

/**
 * 系统解析取第一个结果（语义与旧版一致）
 */
async function systemDnsResolve(domain: string, wantIpv6: boolean): Promise<string> {
  const ips = await systemDnsResolveAll(domain, wantIpv6);
  return ips[0];
}

/**
 * IPv4 解析（本地流程用）：系统 API 优先，失败回退 C 层 native
 * @throws 两路均失败时抛出最后一次的异常
 */
async function resolveIpv4SystemFirst(domain: string): Promise<string> {
  try {
    return await systemDnsResolve(domain, false);
  } catch (e) {
    LLog.warn(TAG, `系统IPv4解析失败，回退native: domain=${domain}, error=${e}`)
    return await native.dnsToIpWithType(domain, 4);
  }
}

/** 核心解析接口自身不可用（参数没传对）时 native 报错的前缀：只有这种情况才退回本地流程 */
const NATIVE_UNAVAILABLE = 'resolveDomain参数错误';

/** 去掉 IPv6 两端的方括号（C++ toIpStr() 对 IPv6 返回 [x] 的格式） */
function stripIpv6Brackets(ip: string): string {
  return ip.startsWith('[') && ip.endsWith(']') ? ip.substring(1, ip.length - 1) : ip;
}

/** 完整解析流程的结果：地址，以及采用的是哪个来源 */
export interface ResolveOutcome {
  address: string; // IPv6 不带方括号
  source: string; // 采用的来源：配置DNS(地址)、权威(应答的服务器)、系统、公网DNS(地址)
  note: string; // 补充说明，如"结果为私网地址，已改用公网 DNS"
}

/** 权威查询的结果：地址，以及是哪台权威服务器应答的 */
export interface AuthoritativeOutcome {
  address: string; // IPv6 不带方括号
  server: string; // 应答的权威服务器
}

/**
 * 按解析偏好解析域名，并带回采用的是哪个来源（域名端点解析的统一入口）
 *
 * 解析交给核心（native.resolveDomain），与连接后核心自己的重解析是同一套流程：
 * 为该域名填写的解析 DNS、域名的权威服务器、系统解析器三路同时查询，按这个顺序取第一个
 * 返回地址的来源。直查不经过系统 DNS 缓存（系统缓存固定 600 秒，DDNS 域名换 IP 后
 * 系统解析读到的还是旧地址），所以排在系统解析器前面。
 *
 * 只有接口自身不可用（参数没传对）才退回本地流程 dnsResolveLocal；
 * 解析本身失败时直接抛出，不再重复查一遍。
 *
 * @param domain 域名
 * @param mode 解析偏好（IP版本四选一）
 * @param scope 解析范围：优先广域网/优先本地（缺省=优先广域网）
 * @param dnsServers 为该域名填写的解析 DNS（缺省为空：只直查权威服务器）
 * @returns 解析结果
 * @throws 解析失败抛出异常
 */
export async function dnsResolveDetailed(domain: string, mode: DnsResolveMode,
  scope: DnsScope = DnsScope.PREFER_WAN, dnsServers: string[] = []): Promise<ResolveOutcome> {
  LLog.info(TAG, `dnsResolveByMode: domain=${domain}, mode=${mode}, scope=${scope}, dnsServers=${JSON.stringify(dnsServers)}`)
  try {
    const outcome = await native.resolveDomain(domain, mode, scope, dnsServers);
    const address = stripIpv6Brackets(outcome.address.trim());
    if (!address) {
      throw new Error('核心未返回解析结果');
    }
    LLog.info(TAG, `dnsResolveByMode: domain=${domain}, resolved=${address}（来源 ${outcome.source}）`)
    return { address: address, source: outcome.source, note: outcome.note } as ResolveOutcome;
  } catch (e) {
    const errMsg = e instanceof Error ? e.message : String(e);
    if (!errMsg.includes(NATIVE_UNAVAILABLE)) {
      LLog.error(TAG, `dnsResolveByMode failed: domain=${domain}, mode=${mode}, error=${errMsg}`)
      throw new Error(`dnsResolveByMode failed: domain=${domain}, mode=${mode}, error=${errMsg}`);
    }
    LLog.warn(TAG, `核心解析接口不可用，退回本地解析流程: domain=${domain}, error=${errMsg}`)
  }
  const localAddress = await dnsResolveLocal(domain, mode, scope);
  return { address: localAddress, source: WgStrings.s('dns_source_local'), note: '' } as ResolveOutcome;
}

/**
 * 按解析偏好解析域名：只取地址（连接时用）。详见 dnsResolveDetailed
 * @returns 解析后的IP字符串（IPv6 不带方括号）
 * @throws 解析失败抛出异常
 */
export async function dnsResolveByMode(domain: string, mode: DnsResolveMode,
  scope: DnsScope = DnsScope.PREFER_WAN, dnsServers: string[] = []): Promise<string> {
  return (await dnsResolveDetailed(domain, mode, scope, dnsServers)).address;
}

/**
 * 只向域名的权威服务器查询（「解析测试」用：与本地解析的结果并排展示，一眼看出是否缓存滞后）
 * 与完整解析流程里的权威来源是同一套查询、同一套解析偏好
 * @param domain 域名
 * @param mode 解析偏好：决定先要 IPv4 还是 IPv6、要不要强制
 * @param dnsServers 为该域名填写的解析 DNS：发现权威服务器时排在公共 DNS 之后询问
 * @returns 权威给出的地址，以及是哪台权威服务器应答的
 * @throws 查询失败抛出异常
 */
export async function resolveAuthoritative(domain: string, mode: DnsResolveMode,
  dnsServers: string[] = []): Promise<AuthoritativeOutcome> {
  const outcome = await native.resolveDomainAuthoritative(domain, mode, dnsServers);
  return { address: stripIpv6Brackets(outcome.address.trim()), server: outcome.server } as AuthoritativeOutcome;
}

/**
 * 当前默认网络的 DNS 服务器（「本地」解析走的就是它们）
 * VPN 已连接时拿到的是 VPN 的 DNS
 * @returns DNS 地址列表；拿不到时为空数组
 */
export async function systemDnsServers(): Promise<string[]> {
  try {
    const netHandle = connection.getDefaultNetSync();
    const properties = await connection.getConnectionProperties(netHandle);
    return properties.dnses.map((it) => it.address).filter((it) => it.length > 0);
  } catch (e) {
    LLog.warn(TAG, `读取当前网络的 DNS 服务器失败: ${e}`)
    return [];
  }
}

/** 「解析测试」里的一行：这一行是谁给的答案、答案是什么 */
export interface DnsTestRow {
  label: string; // 行名：本地 / 权威 / 采用
  server: string; // 答案来自哪个 DNS 服务（显示在结果前面的标签）
  result: string; // 解析结果；失败时为空串或失败原因
  failed: boolean; // 这一路是否失败
  note: string; // 补充说明（如"结果为私网地址，已改用公网 DNS"），没有则为空串
}

/** 从 AllSettled 结果取值：fulfilled 取 value，否则取 fallback */
function settledOf<T>(r: PromiseSettledResult<T>, fallback: T): T {
  return r.status === 'fulfilled' ? r.value : fallback;
}

/**
 * 「解析测试」：三路并排比较，每行标出答案来自哪个 DNS 服务
 * - 本地：系统解析器的结果，标的是当前网络的 DNS 服务器
 * - 权威：域名的权威服务器的结果，标的是应答的那一台
 * - 采用：连接时实际会用的地址，标的是采用的来源
 *
 * 「采用」与连接时调的是同一个接口、同样的参数；「权威」与流程里的权威来源是同一套查询。
 * 「本地」「权威」是另外单独查的参照，不是流程里那两路当时拿到的值：同一个域名有多条记录、
 * 按线路返回不同地址时，可能与「采用」那一路内部拿到的具体记录不同。
 *
 * @param host 域名
 * @param mode 解析偏好
 * @param scope 解析范围
 * @param dnsServers 为该域名填写的解析 DNS
 * @returns 固定三行：本地、权威、采用
 */
export async function runDnsResolveTest(host: string, mode: DnsResolveMode, scope: DnsScope,
  dnsServers: string[]): Promise<DnsTestRow[]> {
  const settled = await Promise.allSettled([
    systemDnsResolveAll(host, wantIpv6ByMode(mode)),
    systemDnsServers(),
    resolveAuthoritative(host, mode, dnsServers),
    dnsResolveDetailed(host, mode, scope, dnsServers),
  ]);
  const local: string[] = settledOf(settled[0], []);
  const dnsList: string[] = settledOf(settled[1], []);
  // 系统解析器说不出自己用的是哪台 DNS：用当前网络的 DNS 列表标出来
  const systemDns = dnsList.length > 0 ? WgStrings.f('dns_system_fmt', dnsList.join(', ')) : WgStrings.s('dns_system_plain');
  const authority: AuthoritativeOutcome = settledOf(settled[2],
    { address: '', server: '' } as AuthoritativeOutcome);
  const adopted: ResolveOutcome = settledOf(settled[3],
    { address: '', source: '', note: '' } as ResolveOutcome);
  return [
    {
      label: WgStrings.s('dns_label_local'),
      server: systemDns,
      result: local.join(', '),
      failed: settled[0].status !== 'fulfilled' || local.length === 0,
      note: ''
    } as DnsTestRow,
    {
      label: WgStrings.s('dns_label_auth'),
      server: authority.server.length > 0 ? authority.server : WgStrings.s('dns_auth_fallback'),
      result: authority.address,
      failed: settled[2].status !== 'fulfilled',
      note: ''
    } as DnsTestRow,
    {
      label: WgStrings.s('dns_label_adopted'),
      server: adopted.source === '系统' ? systemDns : adopted.source,
      result: adopted.address,
      failed: settled[3].status !== 'fulfilled',
      note: adopted.note
    } as DnsTestRow,
  ];
}

/**
 * 本地解析流程（核心解析接口不可用时的后备）：IPv4/IPv6 均先用 HarmonyOS 系统 connection API，
 * 失败回退 C 层 native（dnsToIpWithType）。两者在 OpenHarmony 上是同一个解析器、同一份系统缓存
 * （先例：C 层 getaddrinfo(AF_INET6) 曾返回 EAI_SYSTEM，保留一路兜底）
 *
 * @param domain 域名
 * @param mode 解析偏好（IP版本四选一）
 * @param scope 解析范围：优先广域网/优先本地
 * @returns 解析后的IP字符串
 * @throws 解析失败抛出异常
 */
async function dnsResolveLocal(domain: string, mode: DnsResolveMode, scope: DnsScope): Promise<string> {
  LLog.info(TAG, `dnsResolveLocal: domain=${domain}, mode=${mode}, scope=${scope}`)
  try {
    let result: string;
    let isIpv6Result = false;
    switch (mode) {
      case DnsResolveMode.FORCE_IPV6:
        result = await systemDnsResolve(domain, true);
        isIpv6Result = true;
        break;
      case DnsResolveMode.FORCE_IPV4:
        result = await resolveIpv4SystemFirst(domain);
        break;
      case DnsResolveMode.PREFER_IPV6:
        try {
          result = await systemDnsResolve(domain, true);
          isIpv6Result = true;
        } catch (e) {
          LLog.warn(TAG, `IPv6解析失败，回退IPv4: domain=${domain}, error=${e}`)
          result = await resolveIpv4SystemFirst(domain);
        }
        break;
      case DnsResolveMode.PREFER_IPV4:
      default:
        try {
          result = await resolveIpv4SystemFirst(domain);
        } catch (e) {
          LLog.warn(TAG, `IPv4解析失败，回退IPv6: domain=${domain}, error=${e}`)
          result = await systemDnsResolve(domain, true);
        }
        break;
    }
    // 解析范围处理（详见 applyDnsScope）：WAN=私网结果公网DNS直查；LOCAL=保留本地结果
    if (!isIpv6Result) {
      result = await applyDnsScope(domain, result, scope);
    }
    LLog.info(TAG, `dnsResolveLocal: domain=${domain}, resolved=${result}`)
    return result;
  } catch (e) {
    const errMsg = e instanceof Error ? e.message : String(e);
    LLog.error(TAG, `dnsResolveLocal failed: domain=${domain}, mode=${mode}, error=${errMsg}`)
    throw new Error(`dnsResolveByMode failed: domain=${domain}, mode=${mode}, error=${errMsg}`);
  }
}

/** 私网IPv4判断：10/8、127/8、169.254/16、192.168/16、172.16-31 */
function isPrivateIpv4(ip: string): boolean {
  const m = /^(\d{1,3})\.(\d{1,3})\./.exec(ip);
  if (!m) {
    return false;
  }
  const a = Number(m[1]);
  const b = Number(m[2]);
  return a === 10 || a === 127 || (a === 169 && b === 254) || (a === 192 && b === 168) ||
    (a === 172 && b >= 16 && b <= 31);
}

/**
 * 解析范围处理
 *
 * 部分路由器DNS会对自家DDNS域名返回NAT硬回流的内网IP（实测华为路由器返回
 * leojay.synology.me → 10.3.3.6），若该内网地址恰无服务端会导致隧道永远无法建立。
 * - PREFER_WAN（默认）：系统解析结果为私网IPv4时，向公网DNS（阿里/腾讯）直查
 *   公网A记录；公网DNS失败（纯内网域名场景）则保留系统结果，行为向后兼容。
 * - PREFER_LOCAL：保留本地DNS解析结果（本地内网有对应服务的场景）。
 */
async function applyDnsScope(domain: string, ip: string, scope: DnsScope): Promise<string> {
  if (scope === DnsScope.PREFER_LOCAL) {
    return ip;
  }
  if (!isPrivateIpv4(ip)) {
    return ip;
  }
  LLog.warn(TAG, `解析结果为私网地址(${ip})，尝试公网DNS直查: domain=${domain}`)
  const servers = ['223.5.5.5', '119.29.29.29'];
  for (const server of servers) {
    try {
      const pub = await native.dnsToIpFromServer(domain, 4, server);
      if (pub) {
        LLog.info(TAG, `公网DNS(${server})解析成功: domain=${domain}, resolved=${pub}`)
        return pub;
      }
    } catch (e) {
      LLog.warn(TAG, `公网DNS(${server})解析失败: domain=${domain}, error=${e}`)
    }
  }
  LLog.warn(TAG, `公网DNS均失败，保留系统解析结果: ${ip}`)
  return ip;
}

/**
 * 将 native 抛出的英文/混合错误转换为中文可读信息
 * @param e 错误对象或错误信息字符串
 * @returns 中文错误信息
 */
export function formatDnsError(e: Error | string): string {
  const raw = typeof e === 'string' ? e : e.message;
  if (raw.includes('No address associated') || raw.includes('无IPv4') || raw.includes('无IPv6')) {
    return WgStrings.s('dns_err_no_ip');
  }
  if (raw.includes('Temporary failure')) {
    return WgStrings.s('dns_err_server_unavailable');
  }
  if (raw.includes('Network is unreachable') || raw.includes('网络不可达')) {
    return WgStrings.s('dns_err_unreachable');
  }
  if (raw.includes('Name or service not known') || raw.includes('域名无法识别')) {
    return WgStrings.s('dns_err_not_known');
  }
  if (raw.includes('地址族')) {
    return WgStrings.s('dns_err_no_ip');
  }
  if (raw.includes('2100002') || raw.includes('2101007')) {
    return '网络不可用，请检查网络连接';
  }
  if (raw.includes('2102001') || raw.includes('2102002')) {
    return '域名解析失败，请检查域名拼写或网络';
  }
  return `解析失败：${raw}`;
}

/**
 * 从 WebSitePoint 读取有效 dnsMode（兼容旧数据）
 * 旧数据只有 forceIpv6 字段时：forceIpv6===true 映射为 FORCE_IPV6，否则 PREFER_IPV4
 * @param sitePoint 站点点
 * @returns 解析偏好
 */
export function getDnsMode(sitePoint: WebSitePoint): DnsResolveMode {
  if (sitePoint.dnsMode !== undefined) {
    return sitePoint.dnsMode;
  }
  return sitePoint.forceIpv6 ? DnsResolveMode.FORCE_IPV6 : DnsResolveMode.PREFER_IPV4;
}

/**
 * 从 WebSitePoint 读取有效解析范围（缺省=优先广域网）
 * @param sitePoint 站点点
 * @returns 解析范围
 */
export function getDnsScope(sitePoint: WebSitePoint): DnsScope {
  return sitePoint.dnsScope ?? DnsScope.PREFER_WAN;
}

/**
 * 从 WebSitePoint 读取为该域名填写的解析 DNS；没有填写时为空数组
 * @param sitePoint 站点点
 * @returns DNS 服务器地址列表（按填写顺序）
 */
export function getResolveDnsServers(sitePoint: WebSitePoint): string[] {
  return sitePoint.resolveDnsServers ?? [];
}

/**
 * 解析「解析DNS」输入框的内容：英文逗号分隔，去掉首尾空白与空项
 * @param input 输入框原文
 * @returns DNS 服务器地址列表
 */
export function parseResolveDnsServers(input: string): string[] {
  return input.split(',').map((it) => it.trim()).filter((it) => it.length > 0);
}

/** 「解析DNS」输入框里一项的类型 */
export enum ResolveDnsEntryType {
  IPV4 = 0,
  IPV6 = 1,
  DOMAIN = 2,
  INVALID = 3,
}

/** 「解析DNS」输入框里的一项 */
export interface ResolveDnsEntry {
  text: string; // 去掉首尾空白后的原文
  type: ResolveDnsEntryType;
}

/**
 * 读取「解析DNS」输入框的内容并逐项分类
 *
 * 每项可以是 IPv4、IPv6 或域名。域名要先经系统解析器得到它的地址再去查询：
 * 系统解析不通时（如 VPN 的 DNS 要经过不通的隧道）这台 DNS 就用不上，所以界面上会提醒。
 * 另外只支持普通 DNS（UDP 53）：DoH/DoT 专用的域名（如 doh.pub、dot.pub）填了也查不到。
 *
 * @param input 输入框原文（英文逗号分隔）
 * @returns 逐项的分类，顺序与输入一致
 */
export async function classifyResolveDnsServers(input: string): Promise<ResolveDnsEntry[]> {
  const result: ResolveDnsEntry[] = []
  for (const text of parseResolveDnsServers(input)) {
    let type: ResolveDnsEntryType = ResolveDnsEntryType.INVALID
    if (await native.isIpv4(text)) {
      type = ResolveDnsEntryType.IPV4
    } else if (await native.isIpv6(text)) {
      type = ResolveDnsEntryType.IPV6
    } else if (await native.isValidDomain(text)) {
      type = ResolveDnsEntryType.DOMAIN
    }
    result.push({ text: text, type: type } as ResolveDnsEntry)
  }
  return result
}

/** 「解析DNS」里有一项不合法时的报错文案 */
export function invalidResolveDnsMessage(entry: string): string {
  return `DNS 地址 (${entry}) 不合法，必须是合法的IPv4、IPv6地址或域名`
}

/**
 * 输入里有域名时给出提示；没有域名返回空串
 * @param entries classifyResolveDnsServers 的结果（不含不合法项）
 */
export function domainResolveDnsHint(entries: ResolveDnsEntry[]): string {
  const domains: string[] = entries.filter((it) => it.type === ResolveDnsEntryType.DOMAIN).map((it) => it.text)
  if (domains.length === 0) {
    return ''
  }
  return `${domains.join(', ')} 是域名：要先靠系统解析得到它的地址，系统解析不通时用不上，能填 IP 就填 IP`
}

/**
 * 按解析偏好返回目标地址族
 * @param mode 解析偏好
 * @returns true=需要IPv6，false=需要IPv4
 */
export function wantIpv6ByMode(mode: DnsResolveMode): boolean {
  return mode === DnsResolveMode.FORCE_IPV6 || mode === DnsResolveMode.PREFER_IPV6;
}

/**
 * 解析偏好中文名称（用于预览界面只读展示）
 * @param mode 解析偏好
 * @returns 中文描述
 */
export function dnsModeDesc(mode: DnsResolveMode): string {
  switch (mode) {
    case DnsResolveMode.PREFER_IPV6:
      return '优先IPv6';
    case DnsResolveMode.FORCE_IPV6:
      return '强制IPv6';
    case DnsResolveMode.FORCE_IPV4:
      return '强制IPv4';
    case DnsResolveMode.PREFER_IPV4:
    default:
      return '默认优先IPv4';
  }
}
