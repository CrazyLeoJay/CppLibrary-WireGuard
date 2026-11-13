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
import { AppFilterMode } from '../main/ets/model/entity/napi_entity';
import { resolveAppFilterMode } from '../main/ets/model/entity/AppFilterMode';

/**
 * 应用过滤生效模式解析单元测试
 *
 * 背景（2026-11-12 bug修复）：黑/白名单切换丢数据根治后，两份列表独立保留、
 * 都随配置持久化，"数组非空"不再等价于"已启用"，生效模式以显式 appFilterMode 为准；
 * 旧配置缺省该字段时回退按数组推断（included 优先，与历史行为一致）。
 */

const BLACK = ['com.example.a', 'com.example.b'];
const WHITE = ['com.example.c'];

export default function appFilterModeTest() {
  describe('resolveAppFilterMode', () => {
    // ===== 显式字段优先 =====

    it('显式_黑名单模式且双列表共存', 0, () => {
      // 两份列表独立保留后的合法状态：生效模式唯一由 appFilterMode 决定
      expect(resolveAppFilterMode(AppFilterMode.EXCLUDED, BLACK, WHITE))
        .assertEqual(AppFilterMode.EXCLUDED);
    });

    it('显式_白名单模式仅黑名单有值', 0, () => {
      // 数组不再反推模式：生效白名单时黑名单列表只是保留数据
      expect(resolveAppFilterMode(AppFilterMode.INCLUDED, BLACK, undefined))
        .assertEqual(AppFilterMode.INCLUDED);
    });

    it('显式_NONE保留列表未启用', 0, () => {
      // 总开关关闭：列表保留但过滤未启用
      expect(resolveAppFilterMode(AppFilterMode.NONE, BLACK, WHITE))
        .assertEqual(AppFilterMode.NONE);
    });

    it('显式_优先于数组即使数组全空', 0, () => {
      expect(resolveAppFilterMode(AppFilterMode.EXCLUDED, undefined, undefined))
        .assertEqual(AppFilterMode.EXCLUDED);
    });

    // ===== 旧数据缺省字段按数组推断（included 优先，与历史一致） =====

    it('推断_仅白名单有值', 0, () => {
      expect(resolveAppFilterMode(undefined, undefined, WHITE))
        .assertEqual(AppFilterMode.INCLUDED);
    });

    it('推断_仅黑名单有值', 0, () => {
      expect(resolveAppFilterMode(undefined, BLACK, undefined))
        .assertEqual(AppFilterMode.EXCLUDED);
    });

    it('推断_双列表共存时included优先', 0, () => {
      // 历史优先级：initEditData 旧实现先查 included
      expect(resolveAppFilterMode(undefined, BLACK, WHITE))
        .assertEqual(AppFilterMode.INCLUDED);
    });

    it('推断_两份均无值', 0, () => {
      expect(resolveAppFilterMode(undefined, undefined, undefined))
        .assertEqual(AppFilterMode.NONE);
    });

    it('推断_空数组视为无值', 0, () => {
      // 保存时空列表序列化为 undefined，但历史数据可能残留空数组
      expect(resolveAppFilterMode(undefined, [], []))
        .assertEqual(AppFilterMode.NONE);
    });
  });
}
