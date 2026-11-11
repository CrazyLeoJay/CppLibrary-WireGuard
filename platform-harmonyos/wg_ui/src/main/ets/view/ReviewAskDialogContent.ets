/*
 * Copyright [2026] @github-crazyleojay (crazyleojay@163.com/gmail.com)
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
import { dialogMaterial, supportsImmersiveMaterial } from '../ui/WGImmersiveMaterial';
import { ComponentContent, promptAction } from '@kit.ArkUI';
import { common } from '@kit.AbilityKit';
import { BusinessError } from '@kit.BasicServicesKit';
import { UIContext } from '@ohos.arkui.UIContext';
import { LLog } from 'wg_tunnel';
import { ReviewGuide } from '../model/ReviewGuideManager';

const TAG = '好评引导';

/**
 * 好评引导轻询问弹窗参数（ComponentContent + wrapBuilder 单对象参数规范）
 */
export interface ReviewAskDialogParams {
  onDecline: () => void;
  onAccept: () => void;
}

/**
 * 弹出好评引导轻询问弹窗（全局可用，不依赖具体页面）：
 * 先占一次询问配额并记录时刻；「暂不」计拒绝降频（满2次永不再问），
 * 「去评价」才拉系统应用内评论弹窗（不无谓消耗系统侧评论配额）。
 * 主页连接成功沿与设置页调试入口（模拟连接成功）共用此入口。
 */
export function openReviewAskDialog(ui: UIContext): void {
  ReviewGuide.markAsked();
  const contentNode = new ComponentContent(ui, wrapBuilder(buildReviewAskDialog), {
    onDecline: (): void => {
      ReviewGuide.markDeclined();
    },
    onAccept: (): void => {
      const abilityContext = ui.getHostContext() as common.UIAbilityContext;
      ReviewGuide.requestComment(abilityContext, ui)
        .catch((e: BusinessError): void => {
          LLog.warn(TAG, { error: e, message: '应用内评论请求失败' });
        });
    },
  } as ReviewAskDialogParams);
  ui.getPromptAction()
    .openCustomDialogWithController(contentNode, new promptAction.DialogController(), {
      alignment: DialogAlignment.Center,
      autoCancel: true,
      onDidDisappear: () => {
        contentNode.dispose();
      }
    })
    .then((): void => {
      LLog.info(TAG, '好评引导轻询问弹窗已弹出');
    })
    .catch((e: BusinessError): void => {
      LLog.warn(TAG, e);
    });
}

@Builder
export function buildReviewAskDialog(params: ReviewAskDialogParams) {
  ReviewAskDialogContent({
    onDecline: params.onDecline,
    onAccept: params.onAccept,
  })
}

/**
 * 好评引导轻询问弹窗内容（VPN连接成功的价值时刻弹出）：
 * 用户确认「去评价」后才拉起系统应用内评论弹窗——不直接消耗系统评论配额；
 * 点「暂不」由管理器计拒绝次数降频（拒绝满2次后永不再问）。
 */
@ComponentV2
export struct ReviewAskDialogContent {
  @Param onDecline: () => void = (): void => {};
  @Param onAccept: () => void = (): void => {};

  build() {
    Column({ space: '16vp' }) {
      SymbolGlyph($r('sys.symbol.star'))
        .fontSize('36fp')
        .fontColor([$r('app.color.wg_theme_primary')])
      Text('用得还满意吗？')
        .fontSize('18fp')
        .fontWeight(FontWeight.Bold)
      Text('如果 WG 客户端帮到了你，去应用市场给个好评吧。\n你的评价对独立开源开发者非常重要。')
        .fontSize('14fp')
        .fontColor($r('sys.color.font_secondary'))
        .textAlign(TextAlign.Center)

      Row({ space: '12vp' }) {
        Button('暂不')
          .layoutWeight(1)
          .backgroundColor(Color.Transparent)
          .fontColor($r('sys.color.font_secondary'))
          .border({ width: 1, color: $r('app.color.wg_input_border') })
          .onClick(() => {
            this.getDialogController()?.close();
            this.onDecline();
          })
        Button('去评价')
          .layoutWeight(1)
          .backgroundColor($r('app.color.wg_theme_primary'))
          .onClick(() => {
            this.getDialogController()?.close();
            this.onAccept();
          })
      }
      .width('100%')
      .margin({ top: '8vp' })
    }
    .width('80%')
    .padding('24vp')
    .alignItems(HorizontalAlign.Center)
    // 沉浸光感（API 26+）：材质层级在背景色之下；95% 半透明 tint 叠加保证
    // 模拟器/不支持材质的设备上也有弹窗底色；<26 传 undefined 自动忽略
    .backgroundColor(supportsImmersiveMaterial()
      ? $r('app.color.wg_dialog_glass_tint') : $r('app.color.wg_dialog_background_color'))
    .systemMaterial(dialogMaterial())
    .borderRadius($r('sys.float.corner_radius_level7'))
  }
}

/** 预览器直接查看轻询问弹窗UI（不依赖真机/系统评论服务） */
@Preview
@ComponentV2
struct ReviewAskDialogContentPreview {
  build() {
    Column() {
      ReviewAskDialogContent({
        onDecline: (): void => {
        },
        onAccept: (): void => {
        },
      })
    }
    .width('100%')
    .height('100%')
    .justifyContent(FlexAlign.Center)
    .backgroundColor($r('sys.color.background_secondary'))
  }
}
