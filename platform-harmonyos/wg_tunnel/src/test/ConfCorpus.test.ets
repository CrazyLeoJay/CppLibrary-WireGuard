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
import Tools, { regexIpChecker } from '../main/ets/tools/tools';
import { IPAddressArea } from '../main/ets/model/entity/napi_entity';
import { OK_CASES, FAIL_CASES, CorpusCase } from './ConfCorpusData';
import { LLog } from '../main/ets/tools/LLog';

const TAG = 'confCorpus';

/**
 * conf 语料跨层一致性测试（LocalUnit）
 *
 * 语料：仓库根 tests/resources/configs（与 C 侧 Docker conf_corpus 64 例共用单一事实源），
 * 经 tests/gen-conf-corpus.sh 生成 ConfCorpusData.ets 内嵌（LocalUnit 无法运行期读文件），
 * run-local-unit-test.sh 每次运行前自动再生成。
 *
 * 验证的跨层不变量：C 解析器接受的配置，其 Address/DNS/AllowedIPs 条目必须同样通过
 * ArkTS 侧写入校验（readIpArea，注入 regexIpChecker）；裸地址隐含掩码（v4=/32、v6=/128）
 * 与历史方括号剥除两条规则两侧必须一致——任何一侧规则漂移即失败。
 */

// 语料同步哨兵：与 tests/resources/configs 文件数对齐；不一致=改了语料没重新生成或没提交
const EXPECTED_OK_COUNT = 34;
const EXPECTED_FAIL_COUNT = 18;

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

/** 提取 conf 文本中指定键的全部值（多行累加、键名大小写不敏感、注释剥除——与解析器规则一致） */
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

/** 多值键条目拆分（逗号分隔 + trim + 去空） */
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

/** readIpArea 必须成功；返回解析结果供进一步断言 */
async function mustParse(entry: string, caseName: string): Promise<IPAddressArea> {
  let area: IPAddressArea | undefined = undefined;
  try {
    area = await Tools.readIpArea(entry, regexIpChecker);
  } catch (e) {
    LLog.error(TAG, `${caseName}: 条目 (${entry}) 应通过 ArkTS 写入校验，异常=${JSON.stringify(e)}`);
    expect(false).assertTrue();
  }
  return area!;
}

export default function confCorpusTest() {
  describe('confCorpus', () => {
    // ===== 语料同步哨兵 =====

    it('语料同步_数量与configs目录一致', 0, () => {
      expect(OK_CASES.length).assertEqual(EXPECTED_OK_COUNT);
      expect(FAIL_CASES.length).assertEqual(EXPECTED_FAIL_COUNT);
    });

    // ===== ok 组：C 接受的配置，ArkTS 写入校验必须同样通过 =====

    it('ok组_Address全部通过ArkTS写入校验', 0, async () => {
      for (const testCase of OK_CASES) {
        const entries = splitEntries(collectValues(testCase.content, 'Address'));
        expect(entries.length > 0).assertTrue();
        for (const entry of entries) {
          await mustParse(entry, testCase.name);
        }
      }
    });

    it('ok组_Address裸地址隐含掩码与C侧一致', 0, async () => {
      // 官方语义：无掩码 v4=/32、v6=/128（C 侧 conf_corpus.allowedips_bare_ip_implies_host_mask 对应）
      let bareSeen = 0;
      for (const testCase of OK_CASES) {
        const entries = splitEntries(collectValues(testCase.content, 'Address'));
        for (const entry of entries) {
          if (entry.indexOf('/') >= 0) {
            continue;
          }
          bareSeen += 1;
          const area = await mustParse(entry, testCase.name);
          expect(area.cidr).assertEqual(area.address.isIpv4 ? 32 : 128);
        }
      }
      expect(bareSeen > 0).assertTrue();
    });

    it('ok组_AllowedIPs全部通过ArkTS写入校验', 0, async () => {
      for (const testCase of OK_CASES) {
        const entries = splitEntries(collectValues(testCase.content, 'AllowedIPs'));
        for (const entry of entries) {
          await mustParse(entry, testCase.name);
        }
      }
    });

    it('ok组_DNS_IP条目可写_非IP条目跳过', 0, async () => {
      let skipped = 0;
      let parsed = 0;
      for (const testCase of OK_CASES) {
        const entries = splitEntries(collectValues(testCase.content, 'DNS'));
        for (const entry of entries) {
          const isIpv4 = await regexIpChecker.isIpv4(Tools.stripBrackets(entry));
          const isIpv6 = await regexIpChecker.isIpv6(Tools.stripBrackets(entry));
          if (!isIpv4 && !isIpv6) {
            // 官方 wg-quick 搜索域语义：非 IP 条目两侧一致地跳过
            skipped += 1;
            continue;
          }
          await mustParse(entry, testCase.name);
          parsed += 1;
        }
      }
      expect(parsed > 0).assertTrue();
      expect(skipped > 0).assertTrue();
    });

    it('ok组_历史方括号条目两侧剥除规则一致', 0, async () => {
      // ok_legacy_brackets：[fd00::2]/64 / [240e:56::8888] / [fd00::]/64
      const legacy = OK_CASES.find((it: CorpusCase) => it.name === 'ok_legacy_brackets.conf');
      expect(legacy !== undefined).assertTrue();
      const area = await mustParse('[fd00::2]/64', 'ok_legacy_brackets.conf');
      expect(area.address.ip).assertEqual('fd00::2');
      expect(area.cidr).assertEqual(64);
      expect(area.address.isIpv4).assertFalse();
    });

    // 单行配置：C 侧补换行后能解析，这里的提取要看到同样的行（注释不能吞掉后面的键）
    it('ok组_单行配置按段头和键名还原后逐行提取', 0, () => {
      const single: CorpusCase | undefined = OK_CASES.find((it: CorpusCase) => it.name === 'ok_single_line.conf');
      const commented: CorpusCase | undefined =
        OK_CASES.find((it: CorpusCase) => it.name === 'ok_single_line_comment.conf');
      expect(single !== undefined && commented !== undefined).assertTrue();
      expect(/[\r\n]/.test(single!.content.trim())).assertFalse();
      expect(/[\r\n]/.test(commented!.content.trim())).assertFalse();
      // ok_single_line：Address 两个条目，两个 Peer 的 AllowedIPs 共四个条目
      const addresses: string[] = splitEntries(collectValues(single!.content, 'Address'));
      expect(addresses.length).assertEqual(2);
      expect(addresses[0]).assertEqual('10.0.0.2/24');
      expect(addresses[1]).assertEqual('fd00::2/64');
      expect(splitEntries(collectValues(single!.content, 'AllowedIPs')).length).assertEqual(4);
      // ok_single_line_comment：整行注释和行内注释都不影响后面的键
      const dns: string[] = collectValues(commented!.content, 'DNS');
      expect(dns.length).assertEqual(1);
      expect(dns[0]).assertEqual('8.8.8.8');
    });

    // ===== fail 组：C 拒绝的非法值，ArkTS 写入校验必须同样拒绝 =====

    it('fail组_非法值镜像拒绝', 0, async () => {
      // 镜像 fail_cidr_v4_over32 / fail_cidr_v6_over128 / fail_allowedips_invalid_addr 的值语义
      const rejected: string[] = ['10.0.0.0/33', 'fd00::/129', 'foo', '999.999.999.999'];
      for (const entry of rejected) {
        let thrown = false;
        try {
          await Tools.readIpArea(entry, regexIpChecker);
        } catch (e) {
          thrown = true;
        }
        expect(thrown).assertTrue();
      }
    });
  });
}
