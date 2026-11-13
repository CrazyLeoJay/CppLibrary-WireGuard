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
import { IPAddressArea, WGConfInterface } from '../main/ets/model/entity/napi_entity';

/**
 * ArkTS 端配置读写规则单元测试（LocalUnit，注入 regexIpChecker 替代 native 判定）
 *
 * 覆盖规则（与 C 侧 tests/resources/configs 官方兼容矩阵对应的 ArkTS 侧职责）：
 * - getIpAreas：读取 ipAreas 数组优先 → 回退旧单 ipArea → 空
 * - readIpAreaList：写入校验——逗号拆分/裸地址补默认掩码(v4=/32,v6=/128)/剥方括号/
 *   掩码按族范围(v4 0-32, v6 0-128)/最多2条且各族一条
 * - ipAreaToText：文本化无掩码省略斜杠（round-trip 与回填规则）
 * - pickPrimaryIpArea：双写主地址取首个 v4（无 v4 取首个）
 * - stripBrackets：历史方括号格式剥除
 */

const V4 = '10.0.0.2';
const V6 = 'fd00::2';

function areaOf(ip: string, isIpv4: boolean, cidr: number): IPAddressArea {
  return { address: { ip: ip, isIpv4: isIpv4 }, cidr: cidr };
}

async function expectReject(content: string): Promise<void> {
  let thrown = false;
  try {
    await Tools.readIpAreaList(content, regexIpChecker);
  } catch (e) {
    thrown = true;
  }
  expect(thrown).assertTrue();
}

export default function wgConfRulesTest() {
  describe('wgConfRules', () => {
    // ===== 读取规则：getIpAreas（新字段优先、旧字段回退） =====

    it('读取_ipAreas数组优先原样返回', 0, () => {
      const inter: WGConfInterface = {
        deviceName: 'a', privateKey: 'k',
        ipArea: areaOf(V4, true, 24),
        ipAreas: [areaOf(V4, true, 24), areaOf(V6, false, 64)],
        dns: [],
      };
      const areas = Tools.getIpAreas(inter);
      expect(areas.length).assertEqual(2);
      expect(areas[0].address.ip).assertEqual(V4);
      expect(areas[1].address.ip).assertEqual(V6);
    });

    it('读取_旧配置回退单ipArea', 0, () => {
      const inter: WGConfInterface = {
        deviceName: 'a', privateKey: 'k',
        ipArea: areaOf(V4, true, 24),
        dns: [],
      };
      const areas = Tools.getIpAreas(inter);
      expect(areas.length).assertEqual(1);
      expect(areas[0].cidr).assertEqual(24);
    });

    it('读取_两字段均无返回空数组', 0, () => {
      const inter: WGConfInterface = { deviceName: 'a', privateKey: 'k', dns: [] };
      expect(Tools.getIpAreas(inter).length).assertEqual(0);
      expect(Tools.getIpAreas(undefined).length).assertEqual(0);
    });

    // ===== 写入校验规则：readIpAreaList =====

    it('写入_双栈逗号分隔_含空格', 0, async () => {
      const areas = await Tools.readIpAreaList('10.0.0.2/24, fd00::2/64', regexIpChecker);
      expect(areas.length).assertEqual(2);
      expect(areas[0].address.isIpv4).assertTrue();
      expect(areas[0].cidr).assertEqual(24);
      expect(areas[1].address.isIpv4).assertFalse();
      expect(areas[1].cidr).assertEqual(64);
    });

    it('写入_双栈无空格分隔', 0, async () => {
      const areas = await Tools.readIpAreaList('10.0.0.2/24,fd00::2/64', regexIpChecker);
      expect(areas.length).assertEqual(2);
      expect(areas[1].address.ip).assertEqual(V6);
    });

    it('写入_裸v4隐含掩码32', 0, async () => {
      const areas = await Tools.readIpAreaList('10.0.0.2', regexIpChecker);
      expect(areas[0].cidr).assertEqual(32);
    });

    it('写入_裸v6隐含掩码128', 0, async () => {
      const areas = await Tools.readIpAreaList('fd00::2', regexIpChecker);
      expect(areas[0].cidr).assertEqual(128);
      expect(areas[0].address.isIpv4).assertFalse();
    });

    it('写入_历史方括号格式剥除', 0, async () => {
      const areas = await Tools.readIpAreaList('[fd00::2]/64', regexIpChecker);
      expect(areas[0].address.ip).assertEqual(V6);
      expect(areas[0].cidr).assertEqual(64);
    });

    it('写入_仅v6全零地址合法', 0, async () => {
      // 官方全路由 ::/0 的接口侧同族写法（编辑保存允许）
      const areas = await Tools.readIpAreaList('fd00::/64', regexIpChecker);
      expect(areas[0].address.ip).assertEqual('fd00::');
    });

    it('写入_空输入拒绝', 0, async () => {
      await expectReject('');
      await expectReject(' , ');
    });

    it('写入_非法IP拒绝', 0, async () => {
      await expectReject('abc');
      await expectReject('999.999.999.999');
    });

    it('写入_v4掩码越界拒绝', 0, async () => {
      await expectReject('10.0.0.2/33');
    });

    it('写入_v6掩码越界拒绝', 0, async () => {
      await expectReject('fd00::2/129');
    });

    it('写入_同族两条拒绝', 0, async () => {
      await expectReject('10.0.0.2, 10.0.0.3');
      await expectReject('fd00::1, fd00::2');
    });

    it('写入_超过两条拒绝', 0, async () => {
      await expectReject('10.0.0.2, fd00::2, 10.0.0.3');
    });

    // ===== 文本化规则：ipAreaToText（回填/展示与 round-trip 基础） =====

    it('文本化_带掩码输出ip/cidr', 0, () => {
      expect(Tools.ipAreaToText(areaOf(V4, true, 24))).assertEqual('10.0.0.2/24');
      expect(Tools.ipAreaToText(areaOf(V6, false, 64))).assertEqual('fd00::2/64');
    });

    it('文本化_无掩码省略斜杠', 0, () => {
      expect(Tools.ipAreaToText(areaOf(V4, true, -1))).assertEqual('10.0.0.2');
      expect(Tools.ipAreaToText(areaOf(V6, false, -1))).assertEqual('fd00::2');
    });

    // ===== 双写主地址规则：pickPrimaryIpArea =====

    it('主地址_首个v4优先', 0, () => {
      const v4 = areaOf(V4, true, 24);
      const v6 = areaOf(V6, false, 64);
      expect(Tools.pickPrimaryIpArea([v4, v6])?.address.ip).assertEqual(V4);
      expect(Tools.pickPrimaryIpArea([v6, v4])?.address.ip).assertEqual(V4);
    });

    it('主地址_仅v6取首个', 0, () => {
      const v6 = areaOf(V6, false, 64);
      expect(Tools.pickPrimaryIpArea([v6])?.address.ip).assertEqual(V6);
    });

    it('主地址_空数组返回undefined', 0, () => {
      expect(Tools.pickPrimaryIpArea([])).assertUndefined();
    });

    // ===== 历史方括号剥除：stripBrackets =====

    it('剥括号_完整方括号剥除', 0, () => {
      expect(Tools.stripBrackets('[::1]')).assertEqual('::1');
      expect(Tools.stripBrackets('[fd00::2]')).assertEqual('fd00::2');
    });

    it('剥括号_无括号原样返回', 0, () => {
      expect(Tools.stripBrackets('::1')).assertEqual('::1');
      expect(Tools.stripBrackets('')).assertEqual('');
    });

    it('剥括号_未闭合不剥', 0, () => {
      expect(Tools.stripBrackets('[::1')).assertEqual('[::1');
      expect(Tools.stripBrackets('::1]')).assertEqual('::1]');
    });
  });
}
