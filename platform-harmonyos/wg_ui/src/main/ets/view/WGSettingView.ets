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
import { LLog, AppFilterMode, networkResidueState } from 'wg_tunnel';
import WGSettingViewModel from '../view_model/WGOfMeViewModel';
import { ShareConfigPreviewSheet } from './ShareConfigView';
import { cardMaterial, dialogMaterial, supportsImmersiveMaterial } from '../ui/WGImmersiveMaterial';
import { BusinessError } from '@kit.BasicServicesKit';
import { ComponentContent, promptAction } from '@kit.ArkUI';
import BuildProfile from '../../../../BuildProfile';
import {
  CustomSectionArg,
  CustomSettingsSection,
  getCustomSettingsSections,
  hasCustomFeatures,
} from '../custom/WGCustomGate';

const TAG = "设置界面"

/** 区块 builder 共享入参（区块组件自包含） */
const SECTION_ARG: CustomSectionArg = {};

/** 「修复网络」入口开关：功能仍有未处理问题暂时隐藏；保留全部代码与诊断逻辑，置 true 即恢复 */
const FIX_NETWORK_ENABLED: boolean = false;

/**
 * 设置界面
 *
 * Created on 2026/4/21.
 * @author leojay`fu
 */

@Builder
function WGSettingViewNavDestPage() {
  WGSettingViewNavDest();
}

@Preview
@ComponentV2
struct WGSettingViewNavDest {
  @Param nav: NavPathStack = new NavPathStack();
  @Local vm: WGSettingViewModel = new WGSettingViewModel(this.nav);

  build() {
    NavDestination() {
      WGSettingView({ vm: this.vm })
    }
    .onReady((info) => {
      // pathInfo 是 NavPathInfo（含路由名/参数），真实栈在 pathStack；
      // 误判 pathInfo 会导致 vm.nav 保持构造默认的游离栈，push 静默失效
      if (info.pathStack instanceof NavPathStack) {
        this.vm.nav = info.pathStack
      }
    })
    // 页面重新可见：转发给定制区块（如授权返回后同步开关实际状态）
    .onShown(() => {
      getCustomSettingsSections().forEach((section: CustomSettingsSection) => {
        section.onShown?.();
      });
    })
    .title("设置")
    // 鸿蒙7内嵌卡片：页面二级灰底衬托卡片（深浅色自适应）
    .backgroundColor($r('sys.color.background_secondary'))
  }
}

@ComponentV2
struct WGSettingView {
  @Param @Require vm: WGSettingViewModel;
  @Local showHide: boolean = false;
  @Local showHideClickCount: number = 0;
  /** 分享界面半模态预览开关（调试设置「分享界面测试」，模拟真实分享面板形态） */
  @Local showSharePreviewSheet: boolean = false;
  /** 是否装配了定制模块（open-core 恒 false：隐藏「启用付费功能」开关） */
  @Local customFeaturesPresent: boolean = false;
  maxClick = 10 - 1;

  aboutToAppear(): void {
    this.customFeaturesPresent = hasCustomFeatures();
    this.vm.loadData(this.getUIContext());
    this.vm.refreshNetworkStatus();
    this.vm.startNetworkStatusWatch();
  }

  aboutToDisappear(): void {
    this.vm.stopNetworkStatusWatch();
  }

  /** 「修复网络」小字：当前网络状态实时摘要（当前网络/VPN挂载/残留/是否正常） */
  get networkStatusText(): string {
    const s = networkResidueState;
    if (s.checking) {
      return '正在检测网络状态…';
    }
    if (s.checkedAt === 0) {
      return '尚未检测网络状态';
    }
    if (!s.hasNetwork) {
      return '当前无可用网络，建议检查网络连接';
    }
    // vpnMounted按系统全部网络的BEARER_VPN枚举判定（分流配置下默认网络不切换为VPN，
    // 不能以默认网络bearer为准）；residue=意图已关但VPN网络仍挂载
    if (s.residue) {
      return `当前网络=${s.netType}，VPN网络残留，建议修复`;
    }
    if (s.vpnMounted) {
      return `当前网络=${s.netType}，VPN网络挂载中，网络正常`;
    }
    return `当前网络=${s.netType}，VPN网络未挂载，无残留，网络正常`;
  }

  @Styles
  itemRowStyle(){
    .width('100%')
    .padding({
      top: '8vp',
      bottom: '8vp',
      left: '16vp',
      right: '16vp'
    })
  }

  build() {
    List({ space: '16vp' }) {
      // ===== 应用版本信息 =====
      this.buildAppIconVersionMessage();
      // ===== 应用申明 =====
      this.buildStatement()
      // ===== 导出隧道配置 =====
      this.buildBaseFuns();
      // ===== 定制模块贡献的设置区块（免费/开源构建注册表为空则不渲染） =====
      ForEach(getCustomSettingsSections(), (section: CustomSettingsSection) => {
        if (section.visible()) {
          section.builder.builder(SECTION_ARG)
        }
      }, (section: CustomSettingsSection) => section.id)
      // ===== 应用过滤配置 =====
      this.buildBaseSetting();

      // ===== 调试设置（仅 debug 构建显示）：付费功能开关+开发者模式 =====
      if (BuildProfile.DEBUG) {
        this.buildDebugSettings();
      }

      // ===== 关于 =====
      this.buildForMe();

      ListItem() {
        Column() {
          Text(`联系邮箱：${this.vm.email} (点击复制邮箱地址)`)
            .wordBreak(WordBreak.BREAK_WORD)
            .width('100%')
            .tagStyle()
          Text(
            `项目是我根据WireGuard官方白皮书，使用C++14完全由自己编写，项目中用到的开源项目均已在项目中标记。可以通过在github或者通过邮箱向我提供意见以及改进建议。`)
            .wordBreak(WordBreak.BREAK_WORD)
            .width('100%')
            .tagStyle()
        }
        .alignItems(HorizontalAlign.Start)
        .itemRowStyle()
        .onClick(() => {
          this.vm.copyEmail(this.getUIContext());
        })
      }
    }
    .width('100%')
    .height('100%')
    .listStyle()
    // 鸿蒙7内嵌卡片：列表两侧留边，功能区块以卡片呈现
    .padding({ left: '12vp', right: '12vp' })
  }

  /**
   * 应用icon、版本信息
   */
  @LocalBuilder
  buildAppIconVersionMessage() {
    ListItem() {
      Row({ space: '16vp' }) {
        Image($r('app.media.wg_icon'))
          .aspectRatio(1)
          .width('85vp')
        Column({ space: '8vp' }) {
          Text(`WireGuard for HarmonyOs v${this.vm.appVersion}`)
            .fontSize('18fp')
            .wordBreak(WordBreak.BREAK_WORD)
            .maxLines(3)
            .width('100%')
          Text('开源项目\nAuthor: GitHub/CrazyLeojay ')
            .fontSize('12fp')
        }
        .alignItems(HorizontalAlign.Start)
        .layoutWeight(1)
      }
      .alignItems(VerticalAlign.Top)
      .onClick(() => {
        this.vm.clickToMyGitHubProjectWebSite(this.getUIContext());
      })
      .width('100%')
      .padding({
        top: '16vp',
        left: '16vp',
        right: '16vp'
      })
    }

  }

  /**
   * 申明
   */
  @LocalBuilder
  buildStatement() {
    ListItem() {
      Column() {
        Text($r('app.string.review_instructions'))
          .fontSize('14fp')
          .wordBreak(WordBreak.BREAK_WORD)
          .width('100%')
          .onClick(() => {
            if (this.showHide) {
              this.showHide = false;
            } else if (this.showHideClickCount == this.maxClick) {
              this.showHide = true;
              this.showHideClickCount = 0;
            } else {
              this.showHideClickCount++;
            }
          })
          .tagStyle()
        if (this.showHide) {
          Text($r('app.string.review_instructions_hide'))
            .fontSize('14fp')
            .wordBreak(WordBreak.BREAK_WORD)
            .width('100%')
            .onClick(() => {
              this.showHide = false;
            })
        }
      }
      .layoutWeight(1)
      .itemRowStyle()
    }
  }

  /**
   * 应用基础功能（鸿蒙7分组卡片：两行一组，组内分割线）
   */
  @LocalBuilder
  buildBaseFuns() {
    ListItemGroup() {
      ListItem() {
        Column({ space: '4vp' }) {
          Text("导出隧道配置")
            .defaultTagTitleStyle()
          Text("导出配置为zip文件在下载目录中")
            .width('100%')
            .fontSize('12fp')
        }
        .onClick(() => {
          this.vm.saveConfigToZip(this.getUIContext()).catch((e: BusinessError) => {
            LLog.error(TAG, e)
          })
        })
        .layoutWeight(1)
        .itemRowStyle()
      }
      // 「修复网络」入口暂时隐藏（FIX_NETWORK_ENABLED=false）：功能仍有未处理问题，
      // 代码与诊断逻辑完整保留，置 true 即恢复
      if (FIX_NETWORK_ENABLED) {
        ListItem() {
          Column({ space: '4vp' }) {
            Text("修复网络")
              .defaultTagTitleStyle()
            Text(this.networkStatusText)
              .width('100%')
              .fontSize('12fp')
          }
          .onClick(() => {
            this.vm.repairNetwork(this.getUIContext()).catch((e: BusinessError) => {
              LLog.error(TAG, e)
            })
          })
          .layoutWeight(1)
          .itemRowStyle()
        }
      }
    }
    .divider({
      strokeWidth: '1vp',
      color: $r('app.color.wg_divider_color'),
      startMargin: '16vp',
      endMargin: '16vp',
    })
    .settingGroupCardStyle()
  }


  /**
   * 应用基础设置
   */
  @LocalBuilder
  buildBaseSetting() {
    ListItem() {
      Column({ space: '8vp' }) {
        Text('应用过滤')
          .defaultTagTitleStyle()

        // 默认过滤模式 — 胶囊分段开关
        Row() {
          Text('默认过滤模式')
            .fontSize('16fp')
            .layoutWeight(1)

          // 胶囊分段开关：左半圆(黑名单) + 矩形 + 右半圆(白名单)
          Stack() {
            // 底层：两个半透明背景块
            Row() {
              // 左侧：黑名单背景
              Column()
                .width('50%')
                .height('100%')
                .borderRadius({ topLeft: 14, bottomLeft: 14 })
                .backgroundColor(this.vm.defaultFilterMode === AppFilterMode.EXCLUDED
                  ? $r('app.color.wg_new_card_item_select_color')
                  : $r('app.color.wg_seg_unselected_bg'))

              // 右侧：白名单背景
              Column()
                .width('50%')
                .height('100%')
                .borderRadius({ topRight: 14, bottomRight: 14 })
                .backgroundColor(this.vm.defaultFilterMode === AppFilterMode.INCLUDED
                  ? $r('app.color.wg_new_card_item_select_color')
                  : $r('app.color.wg_seg_unselected_bg'))
            }
            .width('100%')
            .height('100%')

            // 上层：文字标签
            Row() {
              Text('黑名单')
                .fontSize('12fp')
                .fontWeight(this.vm.defaultFilterMode === AppFilterMode.EXCLUDED ? FontWeight.Bold : FontWeight.Normal)
                .fontColor(this.vm.defaultFilterMode === AppFilterMode.EXCLUDED ? Color.White : $r('sys.color.font_secondary'))
                .textAlign(TextAlign.Center)
                .layoutWeight(1)

              Text('白名单')
                .fontSize('12fp')
                .fontWeight(this.vm.defaultFilterMode === AppFilterMode.INCLUDED ? FontWeight.Bold : FontWeight.Normal)
                .fontColor(this.vm.defaultFilterMode === AppFilterMode.INCLUDED ? Color.White : $r('sys.color.font_secondary'))
                .textAlign(TextAlign.Center)
                .layoutWeight(1)
            }
            .width('100%')
            .height('100%')
          }
          .width('152vp')
          .height('28vp')
          .borderRadius(14)
          .border({ width: 1, color: $r('app.color.wg_input_border'), radius: 14 })
        }
        .width('100%')

        // 根据选中模式显示不同注释
        if (this.vm.defaultFilterMode === AppFilterMode.EXCLUDED) {
          Text('黑名单模式：列表中的应用不经过VPN通道，其余应用正常走VPN')
            .fontSize('12fp')
            .fontColor($r('sys.color.font_tertiary'))
            .width('100%')
        } else {
          Text('白名单模式：仅列表中的应用经过VPN通道，其余应用不走VPN')
            .fontSize('12fp')
            .fontColor($r('sys.color.font_tertiary'))
            .width('100%')
        }
      }
      .alignItems(HorizontalAlign.Start)
      .layoutWeight(1)
      .itemRowStyle()
      .onClick(() => {
        this.vm.toggleDefaultFilterMode();
      })
    }
    .settingCardStyle()
  }

  /** 分享界面半模态预览 sheet 主体（应用市场链接假数据渲染真实分享组件） */
  @Builder
  sharePreviewSheetBuilder() {
    ShareConfigPreviewSheet({
      onPreviewClose: (): void => {
        this.showSharePreviewSheet = false;
      },
    })
  }

  /**
   * 调试设置（仅 debug 构建显示）：聚合调试期开关——
   * 付费功能启用（仅装配了定制模块的构建显示）与开发者模式
   */
  @LocalBuilder
  buildDebugSettings() {
    ListItem() {
      Column({ space: '8vp' }) {
        Text('调试设置')
          .defaultTagTitleStyle()

        // 启用付费功能：定制能力只在定制分支构建（wg_custom 装配）才存在，
        // open-core 注册表恒空 → 开关无意义，不展示
        if (this.customFeaturesPresent) {
          Row() {
            Column({ space: '2vp' }) {
              Text('启用付费功能')
                .fontSize('16fp')
              Text('关闭后模拟免费版：定制区块隐藏、悬浮球等功能即时停用')
                .fontSize('12fp')
                .fontColor($r('sys.color.font_tertiary'))
            }
            .alignItems(HorizontalAlign.Start)
            .layoutWeight(1)

            Blank()
            Toggle({ type: ToggleType.Switch, isOn: this.vm.customFeaturesEnabled })
              .selectedColor($r('app.color.wg_theme_primary'))
              // 点击统一由整行onClick处理（防双触发）
              .hitTestBehavior(HitTestMode.None)
          }
          .width('100%')
          .onClick(() => {
            this.vm.toggleCustomFeatures();
          })

          Divider()
            .color($r('app.color.wg_divider_color'))
            .strokeWidth(1)
        }

        Row() {
          Column({ space: '2vp' }) {
            Text('开发者模式')
              .fontSize('16fp')
            Text('开启后在分享页面显示调试信息')
              .fontSize('12fp')
              .fontColor($r('sys.color.font_tertiary'))
          }
          .alignItems(HorizontalAlign.Start)
          .layoutWeight(1)

          Blank()
          Toggle({ type: ToggleType.Switch, isOn: this.vm.developerMode })
            .selectedColor($r('app.color.wg_theme_primary'))
            // 点击统一由整行onClick处理（防双触发）
            .hitTestBehavior(HitTestMode.None)
        }
        .width('100%')
        .onClick(() => {
          // 点击整行切换开发者模式
          this.vm.toggleDeveloperMode();
        })

        Divider()
          .color($r('app.color.wg_divider_color'))
          .strokeWidth(1)

        // 分享界面测试：模拟器无法调起系统分享面板，以半模态 sheet 模拟真实分享面板形态
        Row() {
          Column({ space: '2vp' }) {
            Text('分享界面测试')
              .fontSize('16fp')
            Text('以应用市场链接假数据半模态预览分享界面，调整UI用')
              .fontSize('12fp')
              .fontColor($r('sys.color.font_tertiary'))
          }
          .alignItems(HorizontalAlign.Start)
          .layoutWeight(1)

          Blank()
          SymbolGlyph($r('sys.symbol.chevron_right'))
        }
        .width('100%')
        .onClick(() => {
          this.showSharePreviewSheet = true;
        })
        // 半模态呈现：底部升起+蒙层压暗，近全屏高度（SheetSize.LARGE），
        // dragBar 模拟系统分享面板顶部拖拽条，无关闭按钮（点蒙层/下拉关闭）
        .bindSheet($$this.showSharePreviewSheet, this.sharePreviewSheetBuilder(), {
          detents: [SheetSize.LARGE],
          dragBar: true,
          showClose: false,
          // sheet 容器透明化：让内容根的沉浸材质折射蒙层下的设置页（API26+），
          // 材质在背景色之下，容器留底会盖住折射；API<26 由内容自身透明回落此底色
          backgroundColor: Color.Transparent,
        })

        Divider()
          .color($r('app.color.wg_divider_color'))
          .strokeWidth(1)

        // 好评弹窗测试：评论服务不支持模拟器，需真机（已登录华为账号）验证系统弹窗链路
        Row() {
          Column({ space: '2vp' }) {
            Text('好评弹窗测试')
              .fontSize('16fp')
            Text('直接拉起应用内评论弹窗（仅真机支持，需登录华为账号）')
              .fontSize('12fp')
              .fontColor($r('sys.color.font_tertiary'))
          }
          .alignItems(HorizontalAlign.Start)
          .layoutWeight(1)

          Blank()
          SymbolGlyph($r('sys.symbol.chevron_right'))
        }
        .width('100%')
        .onClick(() => {
          this.vm.testCommentDialog(this.getUIContext());
        })

        // 模拟连接成功：不真实连VPN，连接计数+1并按门槛当场弹轻询问
        // （免真机连满3次，配合「重置好评引导状态」快速验证轻询问全流程）
        Row() {
          Column({ space: '2vp' }) {
            Text('模拟连接成功(好评)')
              .fontSize('16fp')
            Text('连接计数+1，满足门槛当场弹轻询问；未满足toast当前进度')
              .fontSize('12fp')
              .fontColor($r('sys.color.font_tertiary'))
          }
          .alignItems(HorizontalAlign.Start)
          .layoutWeight(1)

          Blank()
          SymbolGlyph($r('sys.symbol.chevron_right'))
        }
        .width('100%')
        .onClick(() => {
          this.vm.simulateReviewConnect(this.getUIContext());
        })

        // 好评引导状态重置：免真实连满3次，配合重开后验证轻询问全流程
        Row() {
          Column({ space: '2vp' }) {
            Text('重置好评引导状态')
              .fontSize('16fp')
            Text('清空连接计数/询问配额/拒绝与完成标记')
              .fontSize('12fp')
              .fontColor($r('sys.color.font_tertiary'))
          }
          .alignItems(HorizontalAlign.Start)
          .layoutWeight(1)

          Blank()
          SymbolGlyph($r('sys.symbol.arrow_2_circlepath'))
        }
        .width('100%')
        .onClick(() => {
          this.vm.resetReviewGuide(this.getUIContext());
        })
      }
      .alignItems(HorizontalAlign.Start)
      .layoutWeight(1)
      .itemRowStyle()
    }
    .settingCardStyle()
  }

  @LocalBuilder
  buildForMeTitle() {
    Text("关于")
      .width("100%")
      .defaultTagTitleStyle()
      .padding({
        left:'16vp'
      })
      .height('35vp')
  }

  /**
   * 关于我、项目说明
   */
  @LocalBuilder
  buildForMe() {
    ListItemGroup({
      header: this.buildForMeTitle(),
    }) {
      ListItem() {
        Row() {
          Text('WG-VPN 主页')
            .fontSize('18fp')
          Blank().layoutWeight(1)
          SymbolGlyph($r('sys.symbol.chevron_right'))
        }
        .listGroupItemStyle()
        .onClick(() => {
          this.vm.clickToWgVpnHome(this.getUIContext());
        })
      }

      // 好评常驻入口：用户主动触发，直达应用市场评论页（不走弹窗配额/自动引导门槛）
      ListItem() {
        Row() {
          Text('去应用市场评价')
            .fontSize('18fp')
          Blank().layoutWeight(1)
          SymbolGlyph($r('sys.symbol.star'))
            .fontColor([$r('app.color.wg_theme_primary')])
        }
        .listGroupItemStyle()
        .onClick(() => {
          this.vm.goReview(this.getUIContext());
        })
      }

      ListItem() {
        Row() {
          Text('使用说明')
            .fontSize('18fp')
          Blank().layoutWeight(1)
          SymbolGlyph($r('sys.symbol.chevron_right'))
        }
        .listGroupItemStyle()
        .onClick(() => {
          this.vm.clickToUserGuide(this.getUIContext());
        })
      }

      ListItem() {
        Row() {
          Text('WireGuard 官网')
            .fontSize('18fp')
          Blank().layoutWeight(1)
          SymbolGlyph($r('sys.symbol.chevron_right'))
        }
        .listGroupItemStyle()
        .onClick(() => {
          this.vm.clickToWireGuardWebSite(this.getUIContext());
        })
      }

      ListItem() {
        Row() {
          Text('WireGuard 白皮书')
            .fontSize('18fp')
          Blank().layoutWeight(1)
          SymbolGlyph($r('sys.symbol.chevron_right'))
        }
        .listGroupItemStyle()
        .onClick(() => {
          this.vm.clickToPapersWebSite(this.getUIContext());
        })
      }

      ListItem() {
        Row() {
          Text('开源库声明')
            .fontSize('18fp')
          Blank().layoutWeight(1)
          SymbolGlyph($r('sys.symbol.chevron_right'))
        }
        .listGroupItemStyle()
        .onClick(() => {
          this.vm.clickToOpenSourceNotice(this.getUIContext());
        })
      }

      ListItem() {
        Row() {
          Text('关于作者')
            .fontSize('18fp')
          Blank().layoutWeight(1)
          SymbolGlyph($r('sys.symbol.chevron_right'))
        }
        .listGroupItemStyle()
        .onClick(() => {
          this.vm.clickToMyGitHubWebSite(this.getUIContext());
        })
      }

      ListItem() {
        Row() {
          Text('联系我')
            .fontSize('18fp')
          Blank().layoutWeight(1)
          SymbolGlyph($r('sys.symbol.chevron_right'))
        }
        .listGroupItemStyle()
        .onClick(() => {
          this.showWechatQRCodeDialog();
        })
      }
    }
    .listGroupStyle()
    .settingGroupCardStyle()
  }

  showWechatQRCodeDialog() {
    const contentNode = new ComponentContent(this.getUIContext(), wrapBuilder(buildWechatQRCodeDialog),
      {} as WechatQRCodeDialogParams
    );
    this.getUIContext()
      .getPromptAction()
      .openCustomDialogWithController(contentNode, new promptAction.DialogController(), {
        alignment: DialogAlignment.Center,
        autoCancel: true
      })
      .then(() => {
        contentNode.dispose();
      })
      .catch((e: BusinessError) => {
        LLog.info(TAG, e);
      });
  }
}

interface WechatQRCodeDialogParams {}

@Builder
function buildWechatQRCodeDialog(_params: WechatQRCodeDialogParams) {
  WechatQRCodeDialogContent()
}

@ComponentV2
struct WechatQRCodeDialogContent {
  build() {
    Column() {
      Image($r('app.media.wechat_qrcode'))
        .width('260vp')
        .height('260vp')
        .objectFit(ImageFit.Contain)
        .borderRadius('16vp')

      Text('微信扫码联系')
        .fontSize('16fp')
        .fontColor($r('sys.color.font_tertiary'))
        .margin({ top: '16vp' })
    }
    .padding('24vp')
    .alignItems(HorizontalAlign.Center)
    // 沉浸光感（API 26+）：ULTRA_THICK 材质 + 95% 半透明 tint 叠加——
    // 模拟器不渲染材质模糊，纯透明会退化成"身后文字清晰透出"，tint 保证两端观感
    // <26 材质传 undefined 被忽略，回落不透明弹窗底色
    .backgroundColor(supportsImmersiveMaterial()
      ? $r('app.color.wg_dialog_glass_tint')
      : $r('app.color.wg_dialog_background_color'))
    .systemMaterial(dialogMaterial())
  }
}

@Extend(Text)
function tagStyle() {
  .fontSize('12fp')
  .fontColor($r('sys.color.font_tertiary'))
}

/**
 * 默认列表样式
 */
@Extend(List)
function listStyle() {
  .width('100%')
  // .height('100%')
}

/** 鸿蒙7内嵌卡片：独立功能行（沉浸光感玻璃卡 API26+；<26 回落系统卡片底色） */
@Extend(ListItem)
function settingCardStyle() {
  .backgroundColor(supportsImmersiveMaterial()
    ? $r('app.color.wg_card_glass_tint')
    : $r('sys.color.comp_background_primary'))
  .systemMaterial(cardMaterial())
  .borderRadius($r('sys.float.corner_radius_level4'))
}

/** 鸿蒙7内嵌卡片：分组容器（沉浸光感玻璃卡 API26+；<26 回落系统卡片底色） */
@Extend(ListItemGroup)
function settingGroupCardStyle() {
  .backgroundColor(supportsImmersiveMaterial()
    ? $r('app.color.wg_card_glass_tint')
    : $r('sys.color.comp_background_primary'))
  .systemMaterial(cardMaterial())
  .borderRadius($r('sys.float.corner_radius_level4'))
}

@Extend(ListItemGroup)
function listGroupStyle() {
  .width('100%')
  // .height('100%')
  .divider({
    strokeWidth: '1vp',
    color: $r('app.color.wg_divider_color'),
  })
}

@Extend(Row)
function listGroupItemStyle(){
  .width('100%')
  .padding({
    top: '16vp',
    bottom: '16vp',
    left: '16vp',
    right: '16vp'
  })
}

@Extend(Text)
function defaultTagTitleStyle() {
  .fontSize('18fp')
  .fontWeight(FontWeight.Bold)
  .width('100%')
}
