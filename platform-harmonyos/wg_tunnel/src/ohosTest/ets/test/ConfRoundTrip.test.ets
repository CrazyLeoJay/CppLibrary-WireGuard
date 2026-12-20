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

import { WireGuard } from '../../../main/ets/model/WGHelper';
import { WGConf, AppFilterMode } from '../../../main/ets/model/entity/napi_entity';
import { WGDBConf } from '../../../main/ets/model/entity/WGConfigEntity';
import { resolveAppFilterMode } from '../../../main/ets/model/entity/AppFilterMode';
import { OK_CASES, FAIL_CASES } from './ConfCorpusData';

/**
 * conf 整链能力设备测试（真 .so + 真 napi 胶水）
 *
 * 与 LocalUnit（参数级规则）互补，本套验证用户视角的整体能力：
 * 1. 导入能力：用户提供的 conf（语料 34 ok）经 WireGuard.readWgConf（native.readWGConf）
 *    正确读取，读取结果与语料交叉一致，且 appFilterMode 导入即物化；
 * 2. 导出能力 + round-trip：实体经 WireGuard.helper.dbConfig2ConfFileContent
 *    （native.wgConfToOfficialStr）导出官方格式，再导回后逐字段与首轮一致——
 *    同时验证 napi 双向转换无损；
 * 3. 拒绝能力：非法 conf（语料 18 fail）必须被拒绝。
 *
 * 失败定位：所有断言错误收集后统一断言，明细经官方链式 .message() 直接落测试结果；
 * 每个用例跑完（无论成败）经 console.info 输出统计摘要（前缀 ConfCorpus——测试进程
 * hilog.info 受流控可能被丢弃，console 通道实测稳定；跑完
 * `hdc shell "hilog -x | grep 'ConfCorpus \['"` 查看全量统计与异常明细）。
 */

const TAG = 'ConfCorpus';

/**
 * 与 C 侧 restoreLineBreaks 同规则：内容里没有换行符（结尾的除外）时，在每个段头和每个已知键名前补换行。
 * 键名表同 C 侧（本应用解析的键加 wg-quick 的键）；不能见「词 =」就切，不含 + 和 / 的 base64 密钥值会被切走。
 * 单行配置（从二维码/聊天窗口复制时换行被替换成空格）C 侧能解析，这里的逐行提取也要看到同样的行
 */
function restoreLineBreaks(content: string): string {
  if (/[\r\n]/.test(content.trim())) {
    return content;
  }
  return content.replace(
    /(\s*\[[A-Za-z]+\]|\s+(?:PrivateKey|PublicKey|PresharedKey|AllowedIPs|Endpoint|PersistentKeepalive|Address|DNS|ListenPort|MTU|FwMark|Table|PreUp|PostUp|PreDown|PostDown|SaveConfig|ExcludedApplications|IncludedApplications|ConfigName)[ \t]*=)/gi,
    '\n$1');
}

/** 与 C 解析器语义对齐的键值提取（多行累加、键名小写、注释剥除） */
function collectValues(content: string, key: string): string[] {
  const want = key.toLowerCase();
  const values: string[] = [];
  const lines = restoreLineBreaks(content).split('\n');
  for (const raw of lines) {
    const line = raw.trim();
    const hashPos = line.indexOf('#');
    const body = (hashPos >= 0 ? line.substring(0, hashPos) : line).trim();
    const eqPos = body.indexOf('=');
    if (eqPos < 0) {
      continue;
    }
    if (body.substring(0, eqPos).trim().toLowerCase() !== want) {
      continue;
    }
    values.push(body.substring(eqPos + 1).trim());
  }
  return values;
}

function splitEntries(values: string[]): string[] {
  const out: string[] = [];
  for (const value of values) {
    const parts = value.split(',');
    for (const part of parts) {
      const trimmed = part.trim();
      if (trimmed.length > 0) {
        out.push(trimmed);
      }
    }
  }
  return out;
}

/** 剥 IPv6 方括号 */
function stripBrackets(ip: string): string {
  if (ip.startsWith('[') && ip.endsWith(']')) {
    return ip.substring(1, ip.length - 1);
  }
  return ip;
}

/** 语料按 [Peer] 段拆分（返回每段的键值表），用于 peer 级交叉断言 */
interface PeerSection {
  publicKey: string;
  allowedIps: string[];
  keepalive: string | undefined;
}

function collectPeerSections(content: string): PeerSection[] {
  const sections: PeerSection[] = [];
  const lines = restoreLineBreaks(content).split('\n');
  for (const raw of lines) {
    const line = raw.trim();
    const hashPos = line.indexOf('#');
    const body = (hashPos >= 0 ? line.substring(0, hashPos) : line).trim();
    if (body.length === 0) {
      continue;
    }
    if (body.toLowerCase() === '[peer]') {
      const section: PeerSection = { publicKey: '', allowedIps: [], keepalive: undefined };
      sections.push(section);
      continue;
    }
    const eqPos = body.indexOf('=');
    if (eqPos < 0 || sections.length === 0) {
      continue;
    }
    const key = body.substring(0, eqPos).trim().toLowerCase();
    const value = body.substring(eqPos + 1).trim();
    const section = sections[sections.length - 1];
    if (key === 'publickey') {
      section.publicKey = value;
    } else if (key === 'allowedips') {
      for (const part of splitEntries([value])) {
        section.allowedIps.push(part);
      }
    } else if (key === 'persistentkeepalive') {
      section.keepalive = value;
    }
  }
  return sections;
}

/** 两轮实体逐字段深比较，返回差异描述列表（空=一致） */
function diffConf(a: WGConf, b: WGConf): string[] {
  const diffs: string[] = [];
  if (a.inter.privateKey !== b.inter.privateKey) {
    diffs.push('privateKey');
  }
  const aAreas = a.inter.ipAreas ?? [];
  const bAreas = b.inter.ipAreas ?? [];
  if (aAreas.length !== bAreas.length) {
    diffs.push(`ipAreas.length ${aAreas.length}!=${bAreas.length}`);
  } else {
    for (let i = 0; i < aAreas.length; i++) {
      if (aAreas[i].address.ip !== bAreas[i].address.ip
        || aAreas[i].address.isIpv4 !== bAreas[i].address.isIpv4
        || aAreas[i].cidr !== bAreas[i].cidr) {
        diffs.push(`ipAreas[${i}]`);
      }
    }
  }
  const aDns = a.inter.dns ?? [];
  const bDns = b.inter.dns ?? [];
  if (aDns.length !== bDns.length) {
    diffs.push(`dns.length ${aDns.length}!=${bDns.length}`);
  } else {
    for (let i = 0; i < aDns.length; i++) {
      if (aDns[i].ip !== bDns[i].ip || aDns[i].isIpv4 !== bDns[i].isIpv4) {
        diffs.push(`dns[${i}]`);
      }
    }
  }
  if (a.inter.listenerPort !== b.inter.listenerPort) {
    diffs.push(`listenerPort ${a.inter.listenerPort}!=${b.inter.listenerPort}`);
  }
  if (a.inter.mtu !== b.inter.mtu) {
    diffs.push(`mtu ${a.inter.mtu}!=${b.inter.mtu}`);
  }
  if (a.inter.appFilterMode !== b.inter.appFilterMode) {
    diffs.push(`appFilterMode ${a.inter.appFilterMode}!=${b.inter.appFilterMode}`);
  }
  const aEx = (a.inter.excludedApplications ?? []).join(',');
  const bEx = (b.inter.excludedApplications ?? []).join(',');
  if (aEx !== bEx) {
    diffs.push('excludedApplications');
  }
  const aIn = (a.inter.includedApplications ?? []).join(',');
  const bIn = (b.inter.includedApplications ?? []).join(',');
  if (aIn !== bIn) {
    diffs.push('includedApplications');
  }
  if (a.peers.length !== b.peers.length) {
    diffs.push(`peers.length ${a.peers.length}!=${b.peers.length}`);
  } else {
    for (let i = 0; i < a.peers.length; i++) {
      const pa = a.peers[i];
      const pb = b.peers[i];
      if (pa.publicKey !== pb.publicKey) {
        diffs.push(`peers[${i}].publicKey`);
      }
      if (pa.endpoint.ipStrOrDomain !== pb.endpoint.ipStrOrDomain) {
        diffs.push(`peers[${i}].endpoint.host ${pa.endpoint.ipStrOrDomain}!=${pb.endpoint.ipStrOrDomain}`);
      }
      if (pa.endpoint.port !== pb.endpoint.port) {
        diffs.push(`peers[${i}].endpoint.port`);
      }
      if (pa.allowedIPs.length !== pb.allowedIPs.length) {
        diffs.push(`peers[${i}].allowedIPs.length`);
      } else {
        for (let j = 0; j < pa.allowedIPs.length; j++) {
          if (pa.allowedIPs[j].address.ip !== pb.allowedIPs[j].address.ip
            || pa.allowedIPs[j].cidr !== pb.allowedIPs[j].cidr) {
            diffs.push(`peers[${i}].allowedIPs[${j}]`);
          }
        }
      }
      if (pa.keepaliveInterval !== pb.keepaliveInterval) {
        diffs.push(`peers[${i}].keepalive`);
      }
      if ((pa.preSharedKey ?? '') !== (pb.preSharedKey ?? '')) {
        diffs.push(`peers[${i}].preSharedKey`);
      }
    }
  }
  return diffs;
}

export default function confRoundTripTest() {
  describe('ConfRoundTrip', () => {

    // 1. 导入能力：34 ok 全量——读取成功 + 语料交叉一致 + appFilterMode 导入即物化
    it('导入能力_语料全量读取一致_含appFilterMode物化', 0, async () => {
      const errors: string[] = [];
      // 统计计数（全绿也输出，供核对覆盖面）
      let readOk = 0;
      let modeNone = 0;
      let modeExcluded = 0;
      let modeIncluded = 0;
      let dnsIpEntries = 0;
      let dnsSkippedEntries = 0;
      let totalAddressEntries = 0;
      let totalAllowedIpEntries = 0;
      for (const testCase of OK_CASES) {
        try {
          const conf = await WireGuard.readWgConf(testCase.content);
          readOk += 1;

          // appFilterMode 导入即物化（导入链路 WGHelper.readWgConf 写入显式字段）
          const expectMode = resolveAppFilterMode(
            undefined, conf.inter.excludedApplications, conf.inter.includedApplications);
          if (conf.inter.appFilterMode !== expectMode) {
            errors.push(`${testCase.name}: appFilterMode=${conf.inter.appFilterMode} 期望=${expectMode}`);
          }
          if (conf.inter.appFilterMode === AppFilterMode.NONE) {
            modeNone += 1;
          } else if (conf.inter.appFilterMode === AppFilterMode.EXCLUDED) {
            modeExcluded += 1;
          } else if (conf.inter.appFilterMode === AppFilterMode.INCLUDED) {
            modeIncluded += 1;
          }

          // Address 交叉一致（数量 + 逐条 ip 文本，历史括号剥除后比对）
          const addrEntries = splitEntries(collectValues(testCase.content, 'Address'));
          totalAddressEntries += addrEntries.length;
          const areas = conf.inter.ipAreas ?? [];
          if (areas.length !== addrEntries.length) {
            errors.push(`${testCase.name}: ipAreas ${areas.length}!=语料 ${addrEntries.length}`);
          } else {
            for (let i = 0; i < areas.length; i++) {
              const expectIp = stripBrackets(addrEntries[i].split('/')[0]);
              if (areas[i].address.ip !== expectIp) {
                errors.push(`${testCase.name}: ipAreas[${i}].ip ${areas[i].address.ip}!=${expectIp}`);
              }
            }
          }

          // DNS 交叉一致：语料中 IP 条目数 === 实体 dns 数（非 IP 搜索域条目两侧一致跳过）
          const dnsEntries = splitEntries(collectValues(testCase.content, 'DNS'));
          let expectDnsCount = 0;
          for (const entry of dnsEntries) {
            const bare = stripBrackets(entry);
            if (await WireGuard.Tools.isIpv4(bare) || await WireGuard.Tools.isIpv6(bare)) {
              expectDnsCount += 1;
            } else {
              dnsSkippedEntries += 1;
            }
          }
          dnsIpEntries += expectDnsCount;
          if ((conf.inter.dns ?? []).length !== expectDnsCount) {
            errors.push(`${testCase.name}: dns ${(conf.inter.dns ?? []).length}!=语料IP条目 ${expectDnsCount}`);
          }

          // Peer 交叉一致（同公钥段去重按 C 规则：语料唯一公钥数 === 实体 peers 数）
          const sections = collectPeerSections(testCase.content);
          const uniqueKeys: string[] = [];
          for (const section of sections) {
            if (!uniqueKeys.includes(section.publicKey)) {
              uniqueKeys.push(section.publicKey);
            }
          }
          if (conf.peers.length !== uniqueKeys.length) {
            errors.push(`${testCase.name}: peers ${conf.peers.length}!=语料唯一公钥 ${uniqueKeys.length}`);
          } else {
            for (let i = 0; i < conf.peers.length; i++) {
              const section = sections.filter((it) => it.publicKey === uniqueKeys[i])[0];
              totalAllowedIpEntries += section.allowedIps.length;
              if (conf.peers[i].allowedIPs.length !== section.allowedIps.length) {
                errors.push(`${testCase.name}: peers[${i}].allowedIPs 数不一致`);
              }
              if (section.keepalive !== undefined) {
                const expectKeepalive = section.keepalive.toLowerCase() === 'off'
                  ? 0 : Number.parseInt(section.keepalive);
                if (conf.peers[i].keepaliveInterval !== expectKeepalive) {
                  errors.push(`${testCase.name}: peers[${i}].keepalive 不一致`);
                }
              }
            }
          }
        } catch (e) {
          errors.push(`${testCase.name}: 读取异常 ${JSON.stringify(e)}`);
        }
      }
      // 统计摘要：全绿也输出（tag=ConfCorpus），失败时附加异常明细
      console.info(`${TAG} [导入能力] 语料 ${OK_CASES.length} 份：读取成功 ${readOk}、异常 ${errors.length}；` +
        `appFilterMode 物化分布 NONE=${modeNone}/EXCLUDED=${modeExcluded}/INCLUDED=${modeIncluded}；` +
        `Address 条目 ${totalAddressEntries}、AllowedIPs 条目 ${totalAllowedIpEntries}、` +
        `DNS IP 条目 ${dnsIpEntries}（非IP跳过 ${dnsSkippedEntries}）` +
        `${errors.length > 0 ? `；失败明细: ${errors.join(' | ')}` : ''}`);
      // 官方推荐链式失败消息（hypium Assert.message），失败明细直接落测试结果
      expect(errors.length).message(`导入能力失败明细: ${errors.join(' | ')}`).assertEqual(0);
    });

    // 2. 导出能力 + round-trip：导出官方格式 → 再导回 → 逐字段一致（验证 napi 双向转换）
    it('导出能力_round_trip全量字段一致', 0, async () => {
      const errors: string[] = [];
      let roundTripOk = 0;
      for (const testCase of OK_CASES) {
        try {
          const first = await WireGuard.readWgConf(testCase.content);
          const dbConf: WGDBConf = { name: testCase.name, conf: first };
          const exported = await WireGuard.helper.dbConfig2ConfFileContent(dbConf);
          const second = await WireGuard.readWgConf(exported);
          const diffs = diffConf(first, second);
          if (diffs.length > 0) {
            errors.push(`${testCase.name}: ${diffs.join(',')}`);
          } else {
            roundTripOk += 1;
          }
        } catch (e) {
          errors.push(`${testCase.name}: 导出/回读异常 ${JSON.stringify(e)}`);
        }
      }
      console.info(`${TAG} [导出能力] 语料 ${OK_CASES.length} 份：导出→回读字段全一致 ${roundTripOk}、` +
        `不一致/异常 ${errors.length}（napi 双向转换）` +
        `${errors.length > 0 ? `；失败明细: ${errors.join(' | ')}` : ''}`);
      expect(errors.length).message(`round-trip 失败明细: ${errors.join(' | ')}`).assertEqual(0);
    });

    // 3. 拒绝能力：18 fail 全量——非法 conf 必须被 readWgConf 拒绝
    it('拒绝能力_非法语料全部拒绝', 0, async () => {
      const errors: string[] = [];
      let thrownOk = 0;
      for (const testCase of FAIL_CASES) {
        let thrown = false;
        try {
          await WireGuard.readWgConf(testCase.content);
        } catch (e) {
          thrown = true;
        }
        if (thrown) {
          thrownOk += 1;
        } else {
          errors.push(`${testCase.name}: 未被拒绝`);
        }
      }
      console.info(`${TAG} [拒绝能力] 非法语料 ${FAIL_CASES.length} 份：正常抛出错误 ${thrownOk}、` +
        `漏拒 ${errors.length}` +
        `${errors.length > 0 ? `；漏拒明细: ${errors.join(' | ')}` : ''}`);
      expect(errors.length).message(`拒绝能力失败明细: ${errors.join(' | ')}`).assertEqual(0);
    });
  });
}
