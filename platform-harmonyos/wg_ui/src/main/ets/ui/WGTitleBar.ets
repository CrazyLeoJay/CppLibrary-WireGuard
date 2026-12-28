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

import { SymbolGlyphModifier } from '@kit.ArkUI';
import { wgBreakpointState, WGBreakpointState } from './WGBreakpoint';

const TAG = "WG标题栏";

/**
 * 标题栏动作项
 *
 * key 用作 ForEach key（业务标识，禁止用索引）；label 在宽屏显示，
 * 同时也是「更多」菜单里的文案；icon 传 sys.symbol 资源。
 */
export interface WGTitleAction {
  /** 业务标识（ForEach key，如 'refresh'） */
  key: string;
  /** 动作标签（宽屏随图标显示；「更多」菜单项的兜底文案） */
  label: ResourceStr;
  /**
   * 动态文案提供器（可选）：「更多」菜单项用它显示当前状态值
   * （如「排序方向：正序」）。在标题栏 build 渲染栈内求值——闭包内读取
   * @Trace 状态即注册依赖，状态变化触发标题栏重建、换新菜单数组刷新
   * （V2 动态文案坑的标准解法，参考 FAB/语言菜单的整体重建模式）。
   */
  dynamicLabel?: () => string;
  /** 符号图标资源（sys.symbol.*） */
  icon: Resource;
  /** 点击回调 */
  action: () => void;
}

/**
 * 全自适应标题栏（手机 / 平板 / PC(2in1) 一套组件全端适配）
 *
 * 解决右侧功能按钮在宽窗下被压缩的问题。渲染形态按系统断点
 * （WGBreakpoint，EntryAbility 挂接后全局生效）切换：
 *
 * 三阶段渐进披露（右侧按钮随窗口宽度压缩/释放）：
 *
 * | 阶段 | 触发条件                              | 形态                                        |
 * |------|---------------------------------------|---------------------------------------------|
 * | 最短 | 宽度放不下「2 图标+菜单」（<约280vp） | 全部动作收进「更多」菜单，只显四点按钮      |
 * | 默认 | 手机正常宽度（sm）                    | 刷新/设置 2 个图标 + 「更多」菜单，恒三按钮 |
 * | 变大 | md 及以上                             | 菜单内图标按钮按宽度动态放出（纯图标）      |
 * | 足够 | lg/xl（平板/PC，≥840vp）              | 空间足够，全部升级「图标+文本」             |
 *
 * 标题区保底：constraintSize minWidth 120vp——任何阶段下按钮区都压缩不到
 * 标题文本；标题过长时在自身区域内省略（文本截断≠被按钮挤压）。
 *
 * 合规（官方一多规格）：图标恒定 24vp（SPEC-12 ≥8vp ✓，一排 ≤8 ✓）；
 * 标题字号梯度 20→22→24fp（SPEC-13 平板 ≤1.5x ✓）；键鼠端 hover 高亮。
 *
 * 接入方式：NavDestination.hideTitleBar(true) 后作为页面第一行内容；
 * 返回键由组件自绘（chevron_left + onBack 事件），根页面传 showBack=false。
 */
@ComponentV2
export struct WGTitleBar {
  /** 标题（单行，超宽省略） */
  @Param @Require title: ResourceStr;
  /** 副标题（可选，单行，超宽省略） */
  @Param subtitle: ResourceStr | undefined = undefined;
  /** 右侧动作列表（顺序即显示顺序；超出的尾部动作按阶段收进「更多」，见类头三阶段表） */
  @Param actions: WGTitleAction[] = [];
  /** 是否显示返回键（根页面不显示） */
  @Param showBack: boolean = false;
  /** 返回键回调 */
  @Event onBack: () => void;

  /** 全局窗口断点（EntryAbility 挂接主窗口后自动更新；未挂接时回落手机形态） */
  @Local bp: WGBreakpointState = wgBreakpointState();
  /** hover 高亮：动作 key / 返回键 / 更多键（键鼠端反馈；触屏不触发 hover 无副作用） */
  @Local hoverActionKey: string = '';
  @Local backHovered: boolean = false;
  @Local moreHovered: boolean = false;

  /** 宽屏（lg/xl：平板/PC，≥840vp）——空间足够，按钮升级「图标+文本」 */
  private isLabeled(): boolean {
    return this.bp.widthBp === WidthBreakpoint.WIDTH_LG || this.bp.widthBp === WidthBreakpoint.WIDTH_XL;
  }

  /** 中档（md：手机横屏/折叠展开）——图标按钮按宽度动态放出 */
  private isMedium(): boolean {
    return this.bp.widthBp === WidthBreakpoint.WIDTH_MD;
  }

  /**
   * 标题+留白的固定占用（vp）：左右 padding 16 + 标题左距 8 + 标题保底 120，
   * 有返回键时再加返回键 40 + 间距 4。
   */
  private reservedWidth(): number {
    return 16 + 8 + 120 + (this.showBack ? 44 : 0);
  }

  /** 动作区可用宽度（vp）；widthVp 未挂接时为 0，调用方需兜底 */
  private availForActions(): number {
    return this.bp.widthVp - this.reservedWidth();
  }

  /** 动作按钮宽度常量：40 热区 + 4 间距（vp） */
  private static readonly ICON_ITEM: number = 44;
  /** 「更多」按钮预留：40 热区 + 4 间距（vp） */
  private static readonly MORE_RESERVE: number = 48;
  /** 默认三按钮态（2 图标 + 菜单）所需最小宽度（vp） */
  private static readonly DEFAULT_TRIO_MIN: number = 136;
  /** 带字按钮估宽基数：图标 24 + 图文间距 6 + 左右内边距 24 + 项间距 4（vp） */
  private static readonly LABELED_BASE: number = 58;
  /** 静态短标签按钮估宽兜底（刷新/设置等 2-4 字级标签，vp） */
  private static readonly STATIC_LABELED_EST: number = 85;
  /** 12fp 字号估宽：CJK 全角 12vp/字符，拉丁/西里尔约 6.5vp/字符 */
  private static readonly CJK_CHAR_VP: number = 12;
  private static readonly LATIN_CHAR_VP: number = 6.5;

  /** 粗估文本渲染宽度（vp）——按码位粗分全角/半角，仅用于放得下几个的判定 */
  private estimateTextWidth(text: string): number {
    let w: number = 0;
    for (let i = 0; i < text.length; i++) {
      w += text.charCodeAt(i) >= 0x2E80 ? WGTitleBar.CJK_CHAR_VP : WGTitleBar.LATIN_CHAR_VP;
    }
    return w;
  }

  /** 带字按钮估宽：有 dynamicLabel 的按实际文案估（含当前状态值），静态标签用兜底常数 */
  private estimateActionWidth(a: WGTitleAction): number {
    if (a.dynamicLabel !== undefined) {
      return WGTitleBar.LABELED_BASE + this.estimateTextWidth(a.dynamicLabel());
    }
    return WGTitleBar.STATIC_LABELED_EST;
  }

  /**
   * 当前阶段最多直接展开的动作数（超出收进「更多」四点菜单）：
   * - lg/xl：带字按钮按估宽从左到右逐个放，放不下的尾部动作回落「更多」
   *   （带状态值的文案较长，俄语/英语在 lg 下限可能放不下全部）；
   * - md：按窗口宽度动态放出纯图标（为「更多」按钮留位），全放得下则无菜单；
   * - sm：默认 2 个（刷新/设置 + 菜单，恒三按钮态）；
   * - 最窄（连默认三按钮都放不下）：0 个——全部进菜单。
   */
  private maxVisibleActions(): number {
    const total: number = this.actions.length;
    if (this.isLabeled()) {
      const width: number = this.bp.widthVp;
      if (width <= 0) {
        // 断点未挂接/宽度未知：回落全展开
        return total;
      }
      const avail: number = this.availForActions();
      let used: number = 0;
      let count: number = 0;
      for (let i = 0; i < total; i++) {
        const itemW: number = this.estimateActionWidth(this.actions[i]);
        if (used + itemW > avail) {
          break;
        }
        used += itemW;
        count++;
      }
      return count;
    }
    if (this.isMedium()) {
      const width: number = this.bp.widthVp;
      if (width <= 0) {
        // 断点未挂接/宽度未知：回落全展开，避免菜单里堆满常用操作
        return total;
      }
      const fit: number = Math.floor((this.availForActions() - WGTitleBar.MORE_RESERVE) / WGTitleBar.ICON_ITEM);
      if (fit >= total) {
        return total;
      }
      return Math.max(fit, 0);
    }
    // sm/xs
    if (this.availForActions() >= WGTitleBar.DEFAULT_TRIO_MIN) {
      return 2;
    }
    return 0;
  }

  /** 当前档位应直接展开的动作（超出上限的尾部动作进「更多」） */
  private visibleActions(): WGTitleAction[] {
    const max: number = this.maxVisibleActions();
    if (this.actions.length <= max) {
      return this.actions;
    }
    return this.actions.slice(0, max);
  }

  /** 当前档位收进「更多」菜单的动作（直接展开数不足时非空） */
  private overflowActions(): WGTitleAction[] {
    const max: number = this.maxVisibleActions();
    if (this.actions.length <= max) {
      return [];
    }
    return this.actions.slice(max);
  }

  /** 标题字号梯度：sm 20fp → md 22fp(1.1x) → lg/xl 24fp(1.2x)，≤1.5x 合规 */
  private titleFontSize(): number {
    if (this.bp.widthBp === WidthBreakpoint.WIDTH_LG || this.bp.widthBp === WidthBreakpoint.WIDTH_XL) {
      return 24;
    }
    if (this.bp.widthBp === WidthBreakpoint.WIDTH_MD) {
      return 22;
    }
    return 20;
  }

  /** 「更多」菜单项（由溢出动作生成；每次 build 换新数组，规避 V2 动态文案不刷新坑。
   *  带 dynamicLabel 的项在此求值——闭包读 @Trace 状态即注册渲染依赖，状态变化
   *  自动重建本组件并换新数组，菜单文案始终反映当前状态） */
  private overflowMenuItems(): MenuElement[] {
    return this.overflowActions().map((a: WGTitleAction): MenuElement => {
      return {
        value: a.dynamicLabel !== undefined ? a.dynamicLabel() : a.label,
        symbolIcon: new SymbolGlyphModifier(a.icon),
        action: (): void => {
          a.action();
        }
      };
    });
  }

  build() {
    Row() {
      if (this.showBack) {
        Row() {
          SymbolGlyph($r('sys.symbol.chevron_left'))
            .fontSize(24)
            .fontColor([$r('sys.color.font_primary')])
        }
        .width(40)
        .height(40)
        .justifyContent(FlexAlign.Center)
        .borderRadius(20)
        .backgroundColor(this.backHovered ? $r('app.color.wg_titlebar_hover_bg') : Color.Transparent)
        .onHover((isHover: boolean) => {
          this.backHovered = isHover;
        })
        .onClick(() => {
          this.onBack();
        })
      }

      // 标题区：layoutWeight 吃掉剩余宽度；minWidth 120 是硬保障——按钮再多
      // 也压缩不到标题文本（超窄窗下溢出的是按钮区，标题恒 ≥120vp）
      Column() {
        Text(this.title)
          .fontSize(this.titleFontSize())
          .fontWeight(FontWeight.Medium)
          .fontColor($r('sys.color.font_primary'))
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
        if (this.subtitle !== undefined) {
          Text(this.subtitle)
            .fontSize(12)
            .fontColor($r('sys.color.font_secondary'))
            .maxLines(1)
            .textOverflow({ overflow: TextOverflow.Ellipsis })
        }
      }
      .alignItems(HorizontalAlign.Start)
      .justifyContent(FlexAlign.Center)
      .layoutWeight(1)
      .constraintSize({ minWidth: 120 })
      .margin({ left: this.showBack ? 4 : 8 })

      // 动作区：随断点切换 图标 / 图标+文字 / 溢出收纳
      Row({ space: 4 }) {
        ForEach(this.visibleActions(), (a: WGTitleAction) => {
          if (!this.isLabeled()) {
            // 最短/默认/变大阶段：40vp 方形热区纯图标
            Row() {
              SymbolGlyph(a.icon)
                .fontSize(24)
                .fontColor([$r('sys.color.font_primary')])
            }
            .width(40)
            .height(40)
            .justifyContent(FlexAlign.Center)
            .borderRadius(20)
            .backgroundColor(this.hoverActionKey === a.key ? $r('app.color.wg_titlebar_hover_bg') : Color.Transparent)
            .onHover((isHover: boolean) => {
              this.hoverActionKey = isHover ? a.key : '';
            })
            .onClick(() => {
              a.action();
            })
          } else {
            // 空间足够（lg/xl）：图标+文本标签（图标恒 24vp，文字 12fp ≥8vp 合规）；
            // 带状态值的动作显示当前值（渲染栈内读 @Trace，切换即重建刷新）
            Row({ space: 6 }) {
              SymbolGlyph(a.icon)
                .fontSize(24)
                .fontColor([$r('sys.color.font_primary')])
              Text(a.dynamicLabel !== undefined ? a.dynamicLabel() : a.label)
                .fontSize(12)
                .fontColor($r('sys.color.font_secondary'))
                .maxLines(1)
            }
            .height(40)
            .constraintSize({ minWidth: 40 })
            .padding({ left: 12, right: 12 })
            .justifyContent(FlexAlign.Center)
            .borderRadius(20)
            .backgroundColor(this.hoverActionKey === a.key ? $r('app.color.wg_titlebar_hover_bg') : Color.Transparent)
            .onHover((isHover: boolean) => {
              this.hoverActionKey = isHover ? a.key : '';
            })
            .onClick(() => {
              a.action();
            })
          }
        }, (a: WGTitleAction) => a.key)

        if (this.overflowActions().length > 0) {
          Row() {
            SymbolGlyph($r('sys.symbol.more'))
              .fontSize(24)
              .fontColor([$r('sys.color.font_primary')])
          }
          .width(40)
          .height(40)
          .justifyContent(FlexAlign.Center)
          .borderRadius(20)
          .backgroundColor(this.moreHovered ? $r('app.color.wg_titlebar_hover_bg') : Color.Transparent)
          .onHover((isHover: boolean) => {
            this.moreHovered = isHover;
          })
          .bindMenu(this.overflowMenuItems())
        }
      }
      .justifyContent(FlexAlign.End)
    }
    .width('100%')
    .height(56)
    .alignItems(VerticalAlign.Center)
    .padding({ left: 8, right: 8 })
  }
}
