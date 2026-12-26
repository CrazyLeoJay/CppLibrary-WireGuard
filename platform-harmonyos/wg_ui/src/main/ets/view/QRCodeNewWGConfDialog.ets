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
import { LLog, WGConf, WireGuard } from 'wg_tunnel';
import { DiyTextInput } from './component/DiyTextInput';
import { dialogMaterial, supportsImmersiveMaterial } from '../ui/WGImmersiveMaterial';
import { AppStrings } from '../utils/AppStrings';

const TAG = "QRCodeDialog"

/**
 * QrCodeDialog参数
 */
export interface QRCodeNewConfig {
  wgConf: WGConf
}

/**
 * 二维码扫描添加配置弹窗
 *
 * Created on 2026/4/25.
 * @author leojay`fu
 */
@ComponentV2
export struct QRCodeNewWGConfDialog {
  @Param @Require wgConf: WGConf
  @Local inputName: string = this.wgConf.inter.deviceName ?? "";
  @Local isSameNameConfig: boolean = false

  aboutToAppear(): void {
    if (!this.wgConf) {
      // 没有参数
      LLog.warn(TAG, "没有配置参数")
      this.getDialogController()?.close();
    }
    this.nameChange()
  }

  @Monitor('inputName')
  nameChange() {
    if (this.inputName && this.inputName.trim().length > 0) {
      const count = WireGuard.helper.config.getCountForName(this.inputName.trim())
      this.isSameNameConfig = count > 0
    }
  }

  build() {
    Column({ space: '16vp' }) {
      Text($r('app.string.dlg_qrcode_title'))

      DiyTextInput({
        tag: AppStrings.s('dlg_tunnel_name'),
        inputId: "qrcode_new_config_name",
        inputValue: this.inputName!!,
      })
      if (this.isSameNameConfig) {
        Text($r('app.string.dlg_name_exists'))
          .fontSize('14fp')
          .width('100%')
      }

      Row({ space: '16vp' }) {
        Button($r('app.string.common_cancel'))
          .layoutWeight(1)
          .onClick(() => {
            if (this.getDialogController()) {
              this.getDialogController()?.close();
            }
          })
        Button($r('app.string.common_confirm'))
          .layoutWeight(1)
          .onClick(() => {
            if (!this.wgConf) {
              this.getUIContext().getPromptAction().showToast({
                message: AppStrings.s('dlg_conf_not_read')
              })
              return
            }
            if (this.inputName.length <= 0) {
              LLog.warn(TAG, "名称太短")
              this.getUIContext().getPromptAction().showToast({
                message: AppStrings.s('dlg_name_too_short')
              })
              return;
            }
            WireGuard.helper.config.insertNewConfig({
              name: this.inputName,
              conf: this.wgConf,
            })
            if (this.getDialogController()) {
              this.getDialogController()?.close();
            }
          })
      }
    }
    .width('80%')
    // 沉浸光感（API 26+）：材质层级在背景色之下；用 95% 半透明 tint 叠加而非纯透明——
    // 模拟器不渲染材质模糊，纯透明会退化成"身后文字清晰透出"，tint 保证两端观感；
    // 旧系统传undefined自动忽略，回落原不透明背景色
    .backgroundColor(supportsImmersiveMaterial()
      ? $r('app.color.wg_dialog_glass_tint') : $r('app.color.wg_dialog_background_color'))
    .systemMaterial(dialogMaterial())
    .padding('16vp')
    .borderRadius($r('sys.float.corner_radius_level7'))
    .justifyContent(FlexAlign.Center)
  }
}