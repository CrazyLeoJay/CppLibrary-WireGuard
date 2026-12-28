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
  /** 动作标签（宽屏随图标显示；也是「更多」菜单项文案） */
  label: ResourceStr;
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
 * | 断点            | 形态                                            |
 * |-----------------|-------------------------------------------------|
 * | WIDTH_XS/SM     | 前 2 个纯图标，其余收进「更多」（保护标题区）   |
 * | WIDTH_MD        | 前 3 个「图标+文字」，其余收进「更多」          |
 * | WIDTH_LG/XL     | 全部「图标+文字」，更多动作自动放开             |
 *
 * 标题区保底：constraintSize minWidth 120vp——任何档位下按钮区都压缩不到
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
  /** 右侧动作列表（顺序即显示顺序；sm 超 2 个 / md 超 3 个的尾部动作收进「更多」） */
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

  /** 窄屏（xs/sm：手机竖屏等）——纯图标形态 */
  private isCompact(): boolean {
    return this.bp.widthBp === WidthBreakpoint.WIDTH_XS || this.bp.widthBp === WidthBreakpoint.WIDTH_SM;
  }

  /** 中档（md：手机横屏/折叠展开）——只展开前 3 个带文字 */
  private isMedium(): boolean {
    return this.bp.widthBp === WidthBreakpoint.WIDTH_MD;
  }

  /**
   * 当前档位最多直接展开的动作数（超出收进「更多」四点菜单）：
   * sm/xs 手机竖屏 2 个（保证标题区宽度，按钮不挤压标题）、md 3 个、lg/xl 全部。
   */
  private maxVisibleActions(): number {
    if (this.isCompact()) {
      return 2;
    }
    if (this.isMedium()) {
      return 3;
    }
    return this.actions.length;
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

  /** 「更多」菜单项（由溢出动作生成；每次 build 换新数组，规避 V2 动态文案不刷新坑） */
  private overflowMenuItems(): MenuElement[] {
    return this.overflowActions().map((a: WGTitleAction): MenuElement => {
      return {
        value: a.label,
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
          if (this.isCompact()) {
            // 窄屏：40vp 方形热区纯图标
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
            // 宽屏：图标+文字标签（图标恒 24vp，文字 12fp ≥8vp 合规）
            Row({ space: 6 }) {
              SymbolGlyph(a.icon)
                .fontSize(24)
                .fontColor([$r('sys.color.font_primary')])
              Text(a.label)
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
