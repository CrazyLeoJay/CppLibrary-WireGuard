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
import WGEditConfigViewModel from '../view_model/WGEditConfigViewModel';
import { AppStrings } from '../utils/AppStrings';
import { ClipboardStatus } from '../view_model/WGEditConfigViewModel';
import { SymbolGlyphModifier } from '@ohos.arkui.modifier';
import { DiyTextInput as WgCardTextInput } from './component/DiyTextInput';
import { DnsTestResultView } from './component/DnsTestResultView';
import PeerEditConfig from 'wg_tunnel/src/main/ets/model/entity/PeerEditConfig';
import WGEditConfigParams from '../entity/WGEditConfigParams';
import { LLog, DnsResolveMode, DnsScope, AppFilterMode, AppFilterItem, isIpv6RouteUnmatchedByInput } from 'wg_tunnel';
import { pasteboard } from '@kit.BasicServicesKit';
import { cardMaterial, supportsImmersiveMaterial } from '../ui/WGImmersiveMaterial';

const TAG = "编辑界面";

@Builder
export function WGEditConfigViewBuilder() {
  WGEditConfigViewNavDest();
}

@Preview
@ComponentV2
export struct WGEditConfigViewNavDest {
  vm: WGEditConfigViewModel = new WGEditConfigViewModel();

  build() {
    NavDestination() {
      WGNewConfigView({ vm: this.vm });
    }
    .onReady((info) => {
      if (info.pathStack instanceof NavPathStack) {
        this.vm.nav = info.pathStack
      }
      const data = info.pathInfo.param as WGEditConfigParams | undefined
      if (data) {
        // 如果数据存在就去加载
        this.vm.initEditData(data).catch((e: BusinessError) => {
          LLog.warn(TAG, e)
        })
      }
    })
    .title($r('app.string.edit_title_new'))
    .hideBackButton(false)
    .menus([
      {
        value: $r('app.string.common_save'),
        symbolIcon: new SymbolGlyphModifier($r('sys.symbol.save')),
        action: () => {
          this.vm.save(this.getUIContext());
        }
      }
    ])
  }
}

@Styles
function cardBackgroundStyle() {
  // 沉浸光感（API 26+）：品牌米色玻璃卡；<26 回落不透明米色（材质在背景色之下）
  .backgroundColor(supportsImmersiveMaterial()
    ? $r('app.color.wg_new_card_glass_tint')
    : $r('app.color.wg_new_card_background_color'))
  .systemMaterial(cardMaterial())
  .borderRadius('16vp')
  .padding('16vp')
  .margin({ left: '16vp', right: '16vp' })
}

/**
 * 新增WG配置
 */

@ComponentV2
export struct WGNewConfigView {
  @Param vm: WGEditConfigViewModel = new WGEditConfigViewModel();
  defaultCardBgColor = $r('app.color.wg_new_card_background_color');

  build() {
    List({
      space: '32vp'
    }) {
      ListItem() {
        // 本地接口编辑界面
        InterfaceEditCardView({ vm: this.vm })
      }

      Repeat(this.vm.peers)
        .each((it) => {
          ListItem() {
            PeerEditCardView({ vm: this.vm, index: it.index, data: it.item })
          }
        })

      ListItem() {
        Row() {
          Text($r('app.string.edit_add_peer'))
            .onClick(() => {
              this.vm.addNewPeer();
            })
            .layoutWeight(1)
            .textAlign(TextAlign.Center)
            .width('100%')
            .padding('16vp')
        }
        .cardBackgroundStyle()
      }
    }
    .width('100%')
    .height('100%')
  }
}

/**
 * 本地接口编辑卡片
 */
@ComponentV2
struct InterfaceEditCardView {
  @Param @Require vm: WGEditConfigViewModel

  build() {
    Column({ space: '16vp' }) {
      Text($r('app.string.peer_local_title'))
        .width('100%')
        .layoutGravity(LocalizedAlignment.START)
        .align(Alignment.Start)
      WgCardTextInput({ inputId: "input1", tag: AppStrings.s('common_field_name'), inputValue: this.vm.client.deviceName!! })
      WgCardTextInput({
        inputId: "input2",
        tag: AppStrings.s('common_field_privkey'),
        inputValue: this.vm.client.privateKey!!,
        onInputWillChange: (it) => {
          if (it.content.length > 64) {
            return false;
          } else {
            return true;
          }
        },
        funBtnList: [{
          type: "symbolBtn",
          symbol: $r('sys.symbol.arrow_2_circlepath'),
          action: () => {
            this.vm.makeKeyPair();
          }
        }]
      })
      WgCardTextInput({
        inputId: "input3",
        tag: AppStrings.s('common_field_pubkey'),
        inputEnable: false,
        placeholder: AppStrings.s('edit_ph_generate'),
        inputValue: this.vm.client.publicKey!!,
        onNoInputTextClick: () => {
          this.vm.copyPublicKeyToSystem(this.getUIContext());
        }
      })
      Row({ space: '8vp' }) {
        WgCardTextInput({
          inputId: "input4",
          tag: AppStrings.s('common_field_lan_ip'),
          placeholder: AppStrings.s('edit_ph_ip_cidr'),
          inputValue: this.vm.client.vpnAddress!!,
          // 宽松字符集（与 Peer 侧一致）：IPv6 冒号/hex 可输入，保存时 readIpAreaList 强校验
          inputFilter: this.vm.inputRegex.noSpace,
        }).layoutWeight(2)
        WgCardTextInput({
          inputId: "input5",
          tag: AppStrings.s('common_field_listen_port'),
          placeholder: AppStrings.s('edit_ph_random'),
          inputValue: this.vm.client.listenerPort!!,
          inputFilter: this.vm.inputRegex.port,
        })
          .layoutWeight(1)
      }
      .width('100%')

      Row({ space: '8vp' }) {
        WgCardTextInput({
          inputId: "input6",
          tag: AppStrings.s('common_field_dns'),
          inputValue: this.vm.client.dnsIps!!,
          inputFilter: this.vm.inputRegex.dns,
        })
          .layoutWeight(2)
        WgCardTextInput({
          inputId: "input7",
          tag: "MTU",
          placeholder: AppStrings.s('edit_ph_auto'),
          inputValue: this.vm.client.mtu!!,
          inputFilter: this.vm.inputRegex.mtu,
        }).layoutWeight(1)
      }
      .width('100%')

      // 应用过滤模块
      AppFilterEditModule({ vm: this.vm })
    }
    .cardBackgroundStyle()
  }
}

/**
 * 应用过滤编辑模块
 */
@ComponentV2
struct AppFilterEditModule {
  @Param @Require vm: WGEditConfigViewModel

  get isFilterOn(): boolean {
    return this.vm.client.filterMode !== AppFilterMode.NONE;
  }

  get modeHintText(): string {
    if (this.vm.client.filterTab === AppFilterMode.EXCLUDED) {
      return AppStrings.s('setting_filter_black_desc');
    }
    return AppStrings.s('setting_filter_white_desc');
  }

  get clipboardButtonText(): string {
    if (this.vm.clipboardStatus === ClipboardStatus.HAS_VALUE) {
      return AppStrings.f('edit_clipboard_get', this.vm.clipboardBundleName ?? '')
    }
    if (this.vm.clipboardStatus === ClipboardStatus.NO_PERMISSION) {
      return AppStrings.s('edit_clipboard_no_perm');
    }
    return AppStrings.s('edit_clipboard_no_value');
  }

  aboutToAppear(): void {
    const context = this.getUIContext().getHostContext() as Context;
    this.vm.checkClipboard(context).catch((e: BusinessError) => {
      LLog.warn(TAG, `checkClipboard failed: ${JSON.stringify(e)}`);
    });
    // 监听剪贴板内容变化，自动更新按钮状态
    try {
      const pasteboard_ = pasteboard.getSystemPasteboard();
      pasteboard_.on('update', () => {
        LLog.info(TAG, 'Clipboard content changed, re-checking');
        this.vm.checkClipboard(context).catch((e: BusinessError) => {
          LLog.warn(TAG, `checkClipboard on update failed: ${JSON.stringify(e)}`);
        });
      });
    } catch (e) {
      LLog.warn(TAG, `Failed to register clipboard listener: ${JSON.stringify(e)}`);
    }
  }

  aboutToDisappear(): void {
    try {
      const pasteboard_ = pasteboard.getSystemPasteboard();
      pasteboard_.off('update');
    } catch (e) {
      // ignore
    }
  }

  build() {
    Column({ space: '12vp' }) {
      // 标题行 + 启用状态提示 + Switch（开关仅标识是否启用，配置界面常驻）
      Row({ space: '8vp' }) {
        Text($r('app.string.setting_app_filter'))
          .fontSize('16fp')
          .fontWeight(FontWeight.Medium)
        Blank().layoutWeight(1)
        Text(this.isFilterOn ? $r('app.string.common_enabled') : $r('app.string.common_disabled'))
          .fontSize('12fp')
          .fontColor(this.isFilterOn
            ? $r('app.color.wg_theme_primary') : $r('sys.color.font_tertiary'))
        Toggle({
          type: ToggleType.Switch,
          isOn: this.isFilterOn,
        })
          .selectedColor($r('app.color.wg_theme_primary'))
          .onChange((isOn: boolean) => {
            // 开关仅标记启用状态；未启用时列表仍保留、可继续编辑，保存时按未启用落库
            this.vm.setFilterEnabled(isOn);
          })
      }
      .width('100%')

      // 配置区常驻：未启用时降低透明度提示（仍可查看/编辑，两份草稿照常保存）
      Column({ space: '12vp' }) {
        // 模式切换标签行
        Row({ space: '8vp' }) {
          this.buildModeTab(AppFilterMode.EXCLUDED, AppStrings.s('setting_filter_black'))
          this.buildModeTab(AppFilterMode.INCLUDED, AppStrings.s('setting_filter_white'))
        }
        .width('100%')

        // 提示文字
        Text(this.modeHintText)
          .fontSize('12fp')
          .fontColor($r('sys.color.font_tertiary'))
          .width('100%')

        // 包名输入行列表（uid 作稳定 key：防 splice 后节点错位复用导致"点删A删了B"）
        Repeat(this.vm.client.filterApps)
          .key((it: AppFilterItem) => `${it.uid}`)
          .each((it) => {
            Row({ space: '8vp' }) {
              // 图标：分享条目用 share.svg，手动条目用占位符号
              if (it.item.isShared) {
                Image($r('app.media.share'))
                  .width('24vp')
                  .height('24vp')
                  .fillColor($r('app.color.share_debug_accent'))
              } else {
                SymbolGlyph($r('sys.symbol.square_grid_2x2'))
                  .fontSize('24fp')
                  .fontColor([$r('sys.color.font_tertiary')])
              }

              if (it.item.isShared) {
                // 分享条目：只读显示，不可编辑包名
                Column({ space: '2vp' }) {
                  if (it.item.appName && it.item.appName.length > 0) {
                    Text(it.item.appName)
                      .fontSize('14fp')
                      .fontWeight(FontWeight.Medium)
                      .maxLines(1)
                      .textOverflow({ overflow: TextOverflow.Ellipsis })
                  }
                  Text(it.item.bundleName)
                    .fontSize('12fp')
                    .fontColor($r('app.color.share_secondary_text'))
                    .maxLines(1)
                    .textOverflow({ overflow: TextOverflow.Ellipsis })
                }
                .layoutWeight(1)
                .alignItems(HorizontalAlign.Start)
              } else {
                // 手动条目：可编辑 TextInput
                TextInput({ text: it.item.bundleName, placeholder: AppStrings.s('edit_ph_bundle_name') })
                  .layoutWeight(1)
                  .fontSize('14fp')
                  .borderRadius('6vp')
                  .onChange((value: string) => {
                    this.vm.client.filterApps[it.index] = {
                      bundleName: value,
                      appName: it.item.appName,
                      isShared: it.item.isShared,
                    };
                  })
              }

              // 复制当前行：文本可被"从剪贴板获取"重新解析（如 微信(com.tencent.mm)）
              SymbolGlyph($r('sys.symbol.doc_text_on_doc_text'))
                .fontSize('22fp')
                .fontColor([$r('app.color.wg_new_card_item_select_color')])
                .onClick(() => {
                  this.vm.copyFilterApp(it.item, this.getUIContext()).catch((e: BusinessError) => {
                    LLog.warn(TAG, `copyFilterApp failed: ${JSON.stringify(e)}`);
                  });
                })

              SymbolGlyph($r('sys.symbol.minus_circle'))
                .fontSize('24fp')
                .fontColor([$r('app.color.wg_new_card_item_select_color')])
                .onClick(() => {
                  this.vm.client.filterApps.splice(it.index, 1);
                })
            }
            .width('100%')
          })

        // 虚线框添加按钮
        Row() {
          SymbolGlyph($r('sys.symbol.plus'))
            .fontSize('16fp')
            .fontColor([$r('sys.color.font_tertiary')])
          Text($r('app.string.edit_add_app'))
            .fontSize('14fp')
            .fontColor($r('sys.color.font_tertiary'))
        }
        .width('100%')
        .justifyContent(FlexAlign.Center)
        .padding('12vp')
        .border({
          width: 1,
          color: $r('app.color.wg_input_border'),
          radius: 6,
          style: BorderStyle.Dashed,
        })
        .onClick(() => {
          this.vm.addFilterApp();
        })

        // 从剪贴板获取按钮（READ_PASTEBOARD 运行时申请/读取/解析逻辑在 ViewModel；
        // 历史注释：曾因华为权限申请与隐私协议对不上无法发布而整组注释，现随权限开放恢复）
        Row() {
          Text(this.clipboardButtonText)
            .fontSize('14fp')
            .fontColor(Color.Gray)
            .maxLines(2)
            .textOverflow({ overflow: TextOverflow.Ellipsis })
        }
        .width('100%')
        .justifyContent(FlexAlign.Center)
        .padding('12vp')
        .border({
          width: 1,
          color: Color.Gray,
          radius: 6,
          style: BorderStyle.Solid,
        })
        .onClick(() => {
          const context = this.getUIContext().getHostContext() as Context;
          this.vm.addFromClipboard(context, this.getUIContext()).catch((e: BusinessError) => {
            LLog.warn(TAG, `addFromClipboard failed: ${JSON.stringify(e)}`);
          });
        })

        // 说明文字
        Text($r('app.string.edit_app_import_hint'))
          .fontSize('12fp')
          .fontColor($r('sys.color.font_tertiary'))
          .width('100%')
      }
      .width('100%')
      .opacity(this.isFilterOn ? 1 : 0.6)
    }
    .width('100%')
  }

  @Builder
  buildModeTab(mode: AppFilterMode, desc: string) {
    Text(desc)
      .fontSize('12fp')
      .fontColor(this.vm.client.filterTab === mode ? Color.White : $r('sys.color.font_secondary'))
      .backgroundColor(this.vm.client.filterTab === mode
        ? $r('app.color.wg_new_card_item_select_color')
        : Color.Transparent)
      .borderRadius('8vp')
      .padding({
        top: '6vp',
        bottom: '6vp',
        left: '8vp',
        right: '8vp'
      })
      .textAlign(TextAlign.Center)
      .layoutWeight(1)
      .onClick(() => {
        if (this.vm.client.filterTab !== mode) {
          // 切换仅换草稿引用，两份列表独立保留、互不清空；已启用时页签即生效模式
          this.vm.setFilterTab(mode);
        }
      })
  }
}

/**
 * Peer 编辑卡片
 */
@ComponentV2
struct PeerEditCardView {
  @Param @Require vm: WGEditConfigViewModel
  @Param @Require index: number
  @Param @Require data: PeerEditConfig
  private TAG = "Peer编辑";

  build() {
    Column({ space: "16vp" }) {
      Row() {
        Text(AppStrings.f('edit_peer_section', `${this.index + 1}`))
        Blank().layoutWeight(1)
        SymbolGlyph($r('sys.symbol.trash'))
          .fontSize('24fp')
          .onClick(() => {
            this.vm.removePeer(this.data);
          })
      }

      WgCardTextInput({ inputValue: this.data.publicKey!!, inputId: `publicKey_${this.index}`, tag: "公钥" })
      WgCardTextInput({
        inputValue: this.data.preSharedKey!!,
        inputId: `preShareKey_${this.index}`,
        tag: AppStrings.s('common_field_preshared'),
        placeholder: AppStrings.s('edit_ph_optional')
      })
      WgCardTextInput({
        inputValue: this.data.keepaliveInterval!!,
        inputId: `active_${this.index}`,
        tag: AppStrings.s('edit_tag_keepalive'),
        placeholder: AppStrings.s('edit_ph_optional_not_advised'),
        inputFilter: this.vm.inputRegex.num,
        funBtnList: [{
          type: "tag",
          tag: "秒",
          action: () => {
            this.vm.makeKeyPair();
          }
        }]
      })
      WgCardTextInput({
        inputValue: this.data.address!!,
        inputId: `remotePeer_${this.index}`,
        tag: "对端",
        inputFilter: this.vm.inputRegex.noSpace,
      })

      Row() {
        Text(this.data.addressCheckMessage)
          .fontColor(this.data.addressVerify ? $r('app.color.wg_status_ok') : $r('app.color.wg_status_error'))
          .fontSize('12fp')
          .layoutWeight(1)
          .layoutGravity(LocalizedAlignment.START)
        Blank().layoutWeight(0)
      }
      .layoutWeight(0)
      .width("100%")

      // 仅域名时显示解析偏好四选一、解析范围二选一与解析测试
      if (this.data.isDomain) {
        Column({ space: '8vp' }) {
          Text($r('app.string.common_dns_preference'))
            .fontSize('14fp')
            .width('100%')
            .layoutGravity(LocalizedAlignment.START)
          // 单行横排四个选项卡
          Row({ space: '8vp' }) {
            this.buildDnsModeTab(DnsResolveMode.PREFER_IPV4, "默认IPv4")
            this.buildDnsModeTab(DnsResolveMode.PREFER_IPV6, "优先IPv6")
            this.buildDnsModeTab(DnsResolveMode.FORCE_IPV6, "强制IPv6")
            this.buildDnsModeTab(DnsResolveMode.FORCE_IPV4, "强制IPv4")
          }
          .width('100%')

          Text($r('app.string.edit_dns_scope'))
            .fontSize('14fp')
            .width('100%')
            .layoutGravity(LocalizedAlignment.START)
          // 单行横排两个选项卡：本地DNS可能对自家DDNS域名返回NAT硬回流内网IP，
          // 优先广域网时私网结果自动改用公网DNS解析的广域网地址
          Row({ space: '8vp' }) {
            this.buildDnsScopeTab(DnsScope.PREFER_WAN, "优先广域网")
            this.buildDnsScopeTab(DnsScope.PREFER_LOCAL, "优先本地")
          }
          .width('100%')

          // 为这个域名填写的解析 DNS：连接时优先向它直查（不经过系统 DNS 缓存），
          // 留空则只直查域名的权威服务器。可以填 IP 或域名；填域名时下面会提醒它依赖系统解析
          WgCardTextInput({
            inputValue: this.data.resolveDnsServers!!,
            inputId: `resolveDns_${this.index}`,
            tag: "解析DNS",
            placeholder: AppStrings.s('edit_ph_dns'),
            inputFilter: this.vm.inputRegex.dns,
          })
          if (this.data.resolveDnsCheckMessage.length > 0) {
            Text(this.data.resolveDnsCheckMessage)
              .fontColor(this.data.resolveDnsCheckIsError
                ? $r('app.color.wg_status_error') : $r('sys.color.font_secondary'))
              .fontSize('12fp')
              .width('100%')
              .layoutGravity(LocalizedAlignment.START)
          }
        }
        .width('100%')

        // 解析测试按钮（随解析偏好一起显示/隐藏）
        Row() {
          Button($r('app.string.common_dns_test'), { type: ButtonType.Normal })
            .fontSize('14fp')
            .fontColor(Color.White)
            .backgroundColor($r('app.color.wg_new_card_item_select_color'))
            .borderRadius('8vp')
            .height('32vp')
            .padding({ left: '16vp', right: '16vp' })
            .onClick(() => {
              this.data.testDnsResolve(this.getUIContext());
            })
        }
        .width('100%')

        // 解析结果纵向三行（本地、权威、采用），每行标出答案来自哪个 DNS 服务
        if (this.data.dnsTestRows.length > 0) {
          DnsTestResultView({ rows: this.data.dnsTestRows })
        }
      }

      WgCardTextInput({
        inputValue: this.data.allowedIpsInput!!,
        inputId: `ipArea_${this.index}`,
        tag: AppStrings.s('common_field_routes'),
        inputFilter: this.vm.inputRegex.noSpace,
      })
      // 实时告警：路由段含IPv6而接口局域网IP无IPv6（如华硕导出0.0.0.0/0,::/0配纯v4接口），
      // 连接期这些IPv6段将被降级跳过（IPv6流量不走VPN），提前告知并在局域网IP中补配即可
      if (isIpv6RouteUnmatchedByInput(this.vm.client.vpnAddress, this.data.allowedIpsInput)) {
        Row() {
          Text($r('app.string.ipv6_route_unmatched_warning'))
            .fontColor($r('app.color.wg_status_error'))
            .fontSize('12fp')
            .layoutWeight(1)
        }
        .alignSelf(ItemAlign.Start)
        .padding({ left: 2 })
      }
      Row() {
        Text($r('app.string.seek_router_value_desc'))
          .fontSize('12fp')
      }
      .alignSelf(ItemAlign.Start)
      .padding({ left: 2 })
    }
    .cardBackgroundStyle()
  }

  @Builder
  buildDnsModeTab(mode: DnsResolveMode, desc: string) {
    Text(desc)
      .fontSize('12fp')
      .fontColor(this.data.dnsMode == mode ? Color.White : $r('sys.color.font_secondary'))
      .backgroundColor(this.data.dnsMode == mode
        ? $r('app.color.wg_new_card_item_select_color')
        : Color.Transparent)
      .borderRadius('8vp')
      .padding({
        top: '6vp',
        bottom: '6vp',
        left: '4vp',
        right: '4vp'
      })
      .textAlign(TextAlign.Center)
      .layoutWeight(1)
      .onClick(() => {
        this.data.dnsMode = mode;
      })
  }

  @Builder
  buildDnsScopeTab(scope: DnsScope, desc: string) {
    Text(desc)
      .fontSize('12fp')
      .fontColor(this.data.dnsScope == scope ? Color.White : $r('sys.color.font_secondary'))
      .backgroundColor(this.data.dnsScope == scope
        ? $r('app.color.wg_new_card_item_select_color')
        : Color.Transparent)
      .borderRadius('8vp')
      .padding({
        top: '6vp',
        bottom: '6vp',
        left: '4vp',
        right: '4vp'
      })
      .textAlign(TextAlign.Center)
      .layoutWeight(1)
      .onClick(() => {
        this.data.dnsScope = scope;
      })
  }
}


