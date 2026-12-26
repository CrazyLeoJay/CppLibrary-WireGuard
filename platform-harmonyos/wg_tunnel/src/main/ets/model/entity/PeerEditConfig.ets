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
import { LLog, DnsResolveMode, DnsScope, SiteUrlType, WebSitePoint, WireGuard } from '../../../../../Index';
import { WgStrings } from '../../tools/WgStrings';
import { formatDnsError, getDnsMode, getDnsScope, getResolveDnsServers, parseResolveDnsServers, ResolveDnsEntry, ResolveDnsEntryType, classifyResolveDnsServers, domainResolveDnsHint, invalidResolveDnsMessage, DnsTestRow, runDnsResolveTest } from '../../tools/DnsResolve';
import { AddressType } from '../ParamsRegex';
import { UIContext } from '@kit.ArkUI';

const TAG = "Peer编辑配置"

/**
 * @author leojay`fu
 */
@ObservedV2
export default class PeerEditConfig {
  @Trace publicKey?: string; // 对等节点的PublicKey
  @Trace preSharedKey?: string; // 预共享密钥。可选
  @Trace address?: string;
  @Trace allowedIpsInput: string = "0.0.0.0/0"; // 允许访问的IP规则（AllowedIPs）：支持IPv4/IPv6段，英文逗号分隔，掩码可省略（自动补全32/128）
  @Trace keepaliveInterval: string = "25"; // 保活时间间隔 s，新建默认25；显式0/清空=不发心跳

  @Trace addressCheckMessage: string = "";
  @Trace addressVerify: boolean = true;

  @Trace dnsMode: DnsResolveMode = DnsResolveMode.PREFER_IPV4; // 解析偏好（四选一）
  @Trace dnsScope: DnsScope = DnsScope.PREFER_WAN; // 解析范围：优先广域网/优先本地
  @Trace resolveDnsServers: string = ""; // 为域名填写的解析 DNS（IPv4/IPv6/域名，英文逗号分隔；留空=只直查权威服务器）
  @Trace resolveDnsCheckMessage: string = ""; // 「解析DNS」输入框下方的提示：填了域名时提醒它依赖系统解析
  @Trace resolveDnsCheckIsError: boolean = false; // 提示是不是"不合法"的错误
  @Trace dnsTestRows: DnsTestRow[] = []; // 「解析测试」的结果：本地、权威、采用三行，每行标出答案来自哪个 DNS 服务
  private resolveDnsCheckSeq: number = 0; // 提示检查的序号：输入连续变化时只采用最后一次的结果

  // 允许访问的IP规则（英文逗号拆分为IPv4/IPv6段数组）
  get allowedIps(): string[] {
    if (!this.allowedIpsInput) {
      return [];
    }
    if (this.allowedIpsInput.includes(",")) {
      return this.allowedIpsInput.split(',')
    } else {
      return [this.allowedIpsInput]
    }
  }

  /**
   * 当前对端地址是否为域名（同步判断，供UI控制显示）
   */
  get isDomain(): boolean {
    if (!this.address || this.address.length === 0) {
      return false;
    }
    return WireGuard.regex.peerAddressCheck(this.address).addressType == AddressType.DOMAIN;
  }

  setAddress(sitePoint: WebSitePoint) {
    if (sitePoint.type == SiteUrlType.IPv6) {
      this.address = `[${sitePoint.ipStrOrDomain}]:${sitePoint.port}`
    } else if (sitePoint.type == SiteUrlType.IPv4) {
      this.address = `${sitePoint.ipStrOrDomain}:${sitePoint.port}`
    } else if (sitePoint.type == SiteUrlType.Domain) {
      this.address = `${sitePoint.ipStrOrDomain}:${sitePoint.port}`
    } else {
      LLog.info(TAG, `异常地址类型：${sitePoint.type} value=${sitePoint.ipStrOrDomain}}`)
    }
    this.dnsMode = getDnsMode(sitePoint);
    this.dnsScope = getDnsScope(sitePoint);
    this.resolveDnsServers = getResolveDnsServers(sitePoint).join(',');
  }

  @Monitor("address")
  listenerAddressChange() {
    const type = WireGuard.regex.peerAddressCheck(this.address)
    this.addressCheckMessage = type.message
    this.addressVerify = type.verify
  }

  @Monitor("resolveDnsServers")
  listenerResolveDnsChange() {
    this.refreshResolveDnsHint()
  }

  /**
   * 重新检查「解析DNS」的内容并刷新提示
   * 填了域名时提醒它依赖系统解析，有不合法的项时直接标出来；保存时另有同样的校验
   */
  async refreshResolveDnsHint(): Promise<void> {
    const seq = ++this.resolveDnsCheckSeq
    const entries: ResolveDnsEntry[] = await classifyResolveDnsServers(this.resolveDnsServers)
    if (seq !== this.resolveDnsCheckSeq) {
      return // 输入又变了，以最后一次为准
    }
    const invalid: ResolveDnsEntry | undefined = entries.find((it) => it.type === ResolveDnsEntryType.INVALID)
    if (invalid !== undefined) {
      this.resolveDnsCheckIsError = true
      this.resolveDnsCheckMessage = invalidResolveDnsMessage(invalid.text)
      return
    }
    this.resolveDnsCheckIsError = false
    this.resolveDnsCheckMessage = domainResolveDnsHint(entries)
  }

  /**
   * 从 address 字符串中提取 host 部分
   * 支持 IPv4:port、[IPv6]:port、domain:port 格式
   * @returns host 字符串，解析失败返回空字符串
   */
  extractHostFromAddress(): string {
    if (!this.address || this.address.length === 0) {
      return "";
    }
    const addr = this.address;
    if (addr.startsWith("[")) {
      const endBracket = addr.indexOf("]");
      if (endBracket === -1) {
        return "";
      }
      return addr.substring(1, endBracket);
    }
    const lastColonIndex = addr.lastIndexOf(":");
    if (lastColonIndex >= 0) {
      const colonCount = (addr.match(/:/g) || []).length;
      if (colonCount === 1) {
        return addr.substring(0, lastColonIndex);
      }
    }
    return addr;
  }

  /**
   * 测试DNS解析：解析当前对端地址的域名
   * 如果不是域名则 Toast 提示，返回 false
   * @param context UIContext，用于 Toast 提示
   * @returns 是否为域名且成功发起解析
   */
  async testDnsResolve(context: UIContext): Promise<boolean> {
    this.dnsTestRows = [];
    const host = this.extractHostFromAddress();
    if (!host) {
      context.getPromptAction().showToast({ message: WgStrings.s('peer_toast_endpoint_empty') });
      return false;
    }
    const isIp = await WireGuard.Tools.isIpAddress(host);
    if (isIp) {
      context.getPromptAction().showToast({ message: WgStrings.s('peer_not_domain') });
      return false;
    }
    try {
      // 三行并排：本地（系统解析）、权威（直接问域名的权威服务器）、
      // 采用（连接时实际使用的解析流程：填写的解析 DNS → 权威 → 系统解析，按所选解析范围）
      const dnsServers = parseResolveDnsServers(this.resolveDnsServers);
      this.dnsTestRows = await runDnsResolveTest(host, this.dnsMode, this.dnsScope, dnsServers);
      return true;
    } catch (e) {
      const err = e instanceof Error ? e : new Error(String(e));
      const message = formatDnsError(err);
      this.dnsTestRows = [{ label: '解析测试', server: '', result: message, failed: true, note: '' } as DnsTestRow];
      return false;
    }
  }
}
