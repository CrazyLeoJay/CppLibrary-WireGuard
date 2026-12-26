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
import {
  MessageType,
  SiteUrlType,
  StreamDirection,
  StreamLogMessage,
  Timestamp,
  Tools,
  WGConfPeer,
  WGDBConf,
  WGEventThrow,
  getDnsMode,
  dnsModeDesc,
  getResolveDnsServers,
  AppFilterMode,
  resolveAppFilterMode,
  isIpv6RouteUnmatched
} from 'wg_tunnel';
import { cardMaterial, supportsImmersiveMaterial } from '../ui/WGImmersiveMaterial';
import { WireGuard } from 'wg_tunnel/src/main/ets/model/WGHelper';
import { LLog } from 'wg_tunnel/src/main/ets/tools/LLog';
import WGConfigPreViewParams from '../entity/WGConfigPreViewParams';
import WGConfigPreViewModel, { IconSwitchBtnParam } from '../view_model/WGConfigPreViewModel';
import { DnsTestResultView } from './component/DnsTestResultView';
import { AppStrings } from '../utils/AppStrings';
import { i18n } from '@kit.LocalizationKit';
import { vpnToggleState } from '../view_model/VpnToggleService';
import { SymbolGlyphModifier } from '@kit.ArkUI';
import { WireGuardNav } from '../../../../Index';
import { SubEventCancel } from 'wg_tunnel/src/main/ets/model/WGEvent';

const TAG = "配置预览"

@Builder
function WGConfigPreViewBuilder() {
  WGConfigPreViewNavDest();
}

@Preview
@ComponentV2
export struct WGConfigPreViewNavDest {
  @Local vm: WGConfigPreViewModel = new WGConfigPreViewModel();
  @Local subTitle: string = "配置预览"

  aboutToAppear(): void {
  }

  build() {
    NavDestination() {
      WGConfigPreView({ vm: this.vm })
    }
    // .hideTitleBar(true)
    .title(`WireGuard：${this.vm.configName}`)
    // .title({
    //   main: `WireGuard：${this.vm.configName}`,
    //   sub: this.subTitle,
    // })
    .onBackPressed(() => {
      this.vm.nav.pop({});
      return true;
    })
    .onReady((data) => {
      if (data.pathStack instanceof NavPathStack) {
        this.vm.nav = data.pathStack
      }

      if (data.pathInfo.param) {
        const params = data.pathInfo.param as WGConfigPreViewParams;
        this.vm.params = params;
        this.vm.loadData(params);
        WireGuard.event.publishVpnStatusQuery();
      } else {
        LLog.warn(TAG, "未得到参数！")
        this.vm.nav.pop({});
        return;
      }
    })
    .menus([
      {
        value: "編輯",
        symbolIcon: new SymbolGlyphModifier($r('sys.symbol.pencil_waveform')),
        action: () => {
          WireGuardNav.navDescToNewWGConfigView(this.vm.nav, { id: this.vm.params!.id, config: this.vm.data }, () => {
            LLog.info(TAG, "更新数据")
            this.vm.updateData()
          })
        }
      }
    ])
  }
}

@ComponentV2
export default struct WGConfigPreView {
  @Param @Require vm: WGConfigPreViewModel;
  throwEvent = WireGuard.event.subscribeVpnThrow((param: WGEventThrow) => {
    LLog.warn(TAG, `接收到VPN异常：${JSON.stringify(param)}}`)
    if (param.type == 'want_no_get_args') {
      // 如果时参数为空的异常，需要提示用户重新启动，有可能是系统问题
      this.vm.isVPNNoGetParamThrow = true
    }
  })
  listener = WireGuard.event.subscribeVpnStreamLogs((log) => {
    this.vm.updateStreamParams(log)
  })
  closeListener = WireGuard.event.subscribeVpnChange((state) => {
    if (!state.isOpen) {
      this.vm.logData.clear()
    }
  })

  aboutToDisappear(): void {
    this.throwEvent.cancel()
    this.listener.cancel()
    this.closeListener.cancel()
  }

  build() {
    if (this.vm.isVPNNoGetParamThrow) {
      Column({ space: '8vp' }) {
        Row() {
          Text(
            "启动异常，没有读取到参数。如果您是第一次碰到这个异常，请尝试重新开启是否能解决。后续将不会有这个问题。\n这个异常是第一次启动VPN时，需要用户确认，用户确认后，系统会自动生成新的启动参数导致后台服务接收错误，此时只需要重新开启即可。\n如还有问题，可以通过设置中的指导提交问题反馈。\n点击这个消息可以关闭本消息。")
            .width('100%')
            .cardBackgroundStyle()
            .backgroundColor($r('app.color.wg_error_banner_bg'))
            .margin({ left: '16vp', right: '16vp' })
            .fontColor($r('app.color.wg_error_banner_text'))
            .layoutWeight(1)
            .onClick(() => {
              this.vm.isVPNNoGetParamThrow = false
            })
        }

        this.buildMain()
      }
      .width('100%')
      .height('100%')
    } else {
      this.buildMain()
    }
  }

  @Builder
  buildMain() {
    List({ space: '16vp' }) {
      ListItem() {
        InterfaceCardView({ vm: this.vm, data: this.vm.client })
      }

      Repeat(this.vm.peers)
        .each((it) => {
          ListItem() {
            PeerCardView({ vm: this.vm, data: it.item, index: it.index })
          }
        })
    }
    .height('100%')
    .width('100%')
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
  .align(Alignment.Start)
}

const ConfigColumnSpace = '4vp'

/**
 * 本地接口编辑卡片
 */
@ComponentV2
struct InterfaceCardView {
  @Param @Require vm: WGConfigPreViewModel
  @Param @Require data: WGDBConf
  @Local publicKey: string = ""
  vpnEvent: SubEventCancel = WireGuard.event.subscribeVpnChange((params) => {
    LLog.info(TAG, `配置发生变化: ${JSON.stringify(params)}`)
    const status = params.status
    if (params.connectedIps) {
      this.vm.connectedIps = params.connectedIps
    }
    this.vm.updateStatus()
  })
  vpnThrow: SubEventCancel = WireGuard.event.subscribeVpnThrow((msg) => {
    LLog.info(TAG, `VPN 异常：${msg}`)
  })

  async aboutToAppear(): Promise<void> {
    this.publicKey = await WireGuard.genPublicKey(this.data.conf.inter.privateKey)
    this.vm.updateStatus();
  }

  aboutToDisappear(): void {
    this.vpnEvent.cancel()
    this.vpnThrow.cancel()
  }

  get filterMode(): AppFilterMode {
    const inter = this.data.conf.inter;
    return resolveAppFilterMode(inter.appFilterMode, inter.excludedApplications, inter.includedApplications);
  }

  /** 未启用过滤但保留了黑/白名单列表时的保留条数提示（空串表示不显示） */
  get retainedFilterHint(): string {
    if (this.filterMode !== AppFilterMode.NONE) {
      return '';
    }
    const excludedCount = this.data.conf.inter.excludedApplications?.length ?? 0;
    const includedCount = this.data.conf.inter.includedApplications?.length ?? 0;
    if (excludedCount === 0 && includedCount === 0) {
      return '';
    }
    return `应用过滤未启用（已保留黑名单 ${excludedCount} 条 · 白名单 ${includedCount} 条，可在编辑页开启）`;
  }

  get filterAppsText(): string {
    if (this.filterMode === AppFilterMode.INCLUDED) {
      return this.data.conf.inter.includedApplications?.join(', ') ?? '';
    }
    if (this.filterMode === AppFilterMode.EXCLUDED) {
      return this.data.conf.inter.excludedApplications?.join(', ') ?? '';
    }
    return '';
  }

  get filterApps(): string[] {
    if (this.filterMode === AppFilterMode.INCLUDED) {
      return this.data.conf.inter.includedApplications ?? [];
    }
    if (this.filterMode === AppFilterMode.EXCLUDED) {
      return this.data.conf.inter.excludedApplications ?? [];
    }
    return [];
  }

  /** 获取包名对应的应用名（从 appFilterMeta 中读取） */
  getAppName(bundleName: string): string | undefined {
    return this.data.conf.inter.appFilterMeta?.[bundleName]?.appName;
  }

  /** 判断包名是否为分享添加 */
  isAppShared(bundleName: string): boolean {
    return this.data.conf.inter.appFilterMeta?.[bundleName]?.isShared ?? false;
  }

  build() {
    Stack() {
      Column({ space: '16vp' }) {
        Text($r('app.string.peer_local_title'))
          .width('100%')
          .layoutGravity(LocalizedAlignment.START)
          .align(Alignment.Start)
        Column({ space: ConfigColumnSpace }) {
          Text($r('app.string.common_field_name')).width('100%').TagStyle()
          Text(this.data.name!!).width('100%').TagContentStyle()
        }

        Column({ space: ConfigColumnSpace }) {
          Text($r('app.string.common_field_pubkey')).width('100%').TagStyle()
          Text(this.publicKey!!)
            .width('100%')
            .TagContentStyle()
            .TextOnlyLineEllipsisStyle()
        }
        .onClick(() => {
          if (this.publicKey.length > 0) {
            this.vm.copy44KeyToSystem(this.getUIContext(), this.publicKey)
          }
        })

        Column({ space: ConfigColumnSpace }) {
          Text($r('app.string.common_field_lan_ip')).width('100%').TagStyle()
          Text(this.vm.getWlanIp!!).width('100%').TagContentStyle()
          // 提前告警：路由段含IPv6而接口无IPv6地址（如华硕导出0.0.0.0/0,::/0配纯v4接口），
          // 连接期这些IPv6段将被降级跳过（IPv6流量不走VPN），在编辑页局域网IP中补配即可
          if (isIpv6RouteUnmatched(Tools.getIpAreas(this.data.conf.inter),
            this.data.conf.peers.map((p: WGConfPeer) => p.allowedIPs))) {
            Text($r('app.string.ipv6_route_unmatched_warning'))
              .width('100%')
              .fontColor($r('app.color.wg_status_error'))
              .fontSize('12fp')
          }
        }

        Column({ space: ConfigColumnSpace }) {
          Text($r('app.string.common_field_dns')).width('100%').TagStyle()
          Text(this.vm.dns!!).width('100%').TagContentStyle()
        }

        // 应用过滤摘要
        if (this.filterMode !== AppFilterMode.NONE) {
          Column({ space: ConfigColumnSpace }) {
            Row({ space: '8vp' }) {
              Text($r('app.string.setting_app_filter')).TagStyle()
              Text(this.filterMode === AppFilterMode.EXCLUDED ? $r('app.string.setting_filter_black') : $r('app.string.setting_filter_white'))
                .fontSize('12fp')
                .fontColor(Color.White)
                .backgroundColor($r('app.color.wg_new_card_item_select_color'))
                .borderRadius('8vp')
                .padding({
                  left: '6vp',
                  right: '6vp',
                  top: '2vp',
                  bottom: '2vp'
                })
            }
            .width('100%')

            // 显示每个包名及其图标和应用名
            if (this.filterApps.length > 0) {
              Column({ space: '8vp' }) {
                Repeat(this.filterApps)
                  .each((it) => {
                    Row({ space: '6vp' }) {
                      // 图标：分享条目用 share.svg，手动条目用占位符号
                      if (this.isAppShared(it.item)) {
                        Image($r('app.media.share'))
                          .width('20vp')
                          .height('20vp')
                          .fillColor($r('app.color.share_debug_accent'))
                      } else {
                        SymbolGlyph($r('sys.symbol.square_grid_2x2'))
                          .fontSize('20fp')
                          .fontColor([Color.Gray])
                      }
                      if (this.getAppName(it.item)) {
                        Column({ space: '1vp' }) {
                          Text(this.getAppName(it.item)!)
                            .fontSize('14fp')
                            .fontWeight(FontWeight.Medium)
                            .maxLines(1)
                            .textOverflow({ overflow: TextOverflow.Ellipsis })
                          Text(it.item)
                            .fontSize('11fp')
                            .fontColor($r('app.color.share_secondary_text'))
                            .maxLines(1)
                            .textOverflow({ overflow: TextOverflow.Ellipsis })
                        }
                        .layoutWeight(1)
                        .alignItems(HorizontalAlign.Start)
                      } else {
                        Text(it.item)
                          .fontSize('14fp')
                          .layoutWeight(1)
                      }
                      if (this.isAppShared(it.item)) {
                        Text($r('app.string.pre_share'))
                          .fontSize('10fp')
                          .fontColor($r('app.color.share_debug_accent'))
                          .border({ width: 1, color: $r('app.color.share_debug_accent'), radius: 4 })
                          .padding({
                            left: '4vp',
                            right: '4vp',
                            top: '1vp',
                            bottom: '1vp'
                          })
                      }
                    }
                    .width('100%')
                  })
              }
              .width('100%')
            }
          }
        } else if (this.retainedFilterHint.length > 0) {
          // 未启用但保留了黑/白名单列表：提示条数，确认数据仍在
          Text(this.retainedFilterHint)
            .fontSize('12fp')
            .fontColor($r('sys.color.font_tertiary'))
            .width('100%')
        }
      }
      .cardBackgroundStyle()

      if (this.vm.busyText != undefined) {
        Text(this.vm.busyText)
          .fontSize('12fp')
          .fontColor($r('sys.color.font_tertiary'))
          .layoutGravity(LocalizedAlignment.TOP_END)
          .margin({
            top: '30vp',
            right: '100vp',
          })
      }
      Toggle({
        type: ToggleType.Switch,
        isOn: this.vm.isVpnOpen!!,
      })
        .selectedColor($r('app.color.wg_theme_primary'))
        .layoutGravity(LocalizedAlignment.TOP_END)
        .margin({
          top: '24vp',
          right: '40vp',
        })
        .enabled(this.vm.isSwitchEnable && vpnToggleState.phase === 'idle')
        .onChange((isOn) => {
          this.vm.onSwitchChange(this.getUIContext(), isOn)
        })
        .onClick((event) => {
          this.vm.setSwitchClick();
        })
    }
  }
}

/**
 * Peer 编辑卡片
 */
@ComponentV2
struct PeerCardView {
  @Param @Require vm: WGConfigPreViewModel
  @Param @Require data: WGConfPeer
  @Param @Require index: number
  private TAG = "";

  build() {
    Column({ space: "16vp" }) {
      Text(AppStrings.f('pre_peer_title', `${this.index + 1}`)).width('100%')
      Column({ space: ConfigColumnSpace }) {
        Text($r('app.string.common_field_pubkey')).width('100%').TagStyle()
        Text(this.data.publicKey!!)
          .width('100%')
          .TagContentStyle()
          .TextOnlyLineEllipsisStyle()
      }
      .onClick(() => {
        this.vm.copy44KeyToSystem(this.getUIContext(), this.data.publicKey)
      })

      if (this.data.preSharedKey) {
        Column({ space: ConfigColumnSpace }) {
          Text($r('app.string.common_field_preshared')).width('100%').TagStyle()
          Text(this.data.preSharedKey!!)
            .width('100%')
            .TagContentStyle()
            .TextOnlyLineEllipsisStyle()
        }
        .onClick(() => {
          this.vm.copy44KeyToSystem(this.getUIContext(), this.data.preSharedKey!)
        })
      }

      Column({ space: ConfigColumnSpace }) {
        Text($r('app.string.common_field_routes')).width('100%').TagStyle()
        Text(`${this.data.allowedIPs.map((it) => `${Tools.stripBrackets(it.address.ip)}/${it.cidr ?? (it.address.isIpv4 ? 32 : 128)}`)
          .join(", ")}`)
          .width('100%')
          .TagContentStyle()
      }

      Column({ space: ConfigColumnSpace }) {
        Text($r('app.string.common_field_endpoint')).width('100%').TagStyle()
        if (this.data.endpoint.type == SiteUrlType.IPv6) {
          Text(`[${this.data.endpoint.ipStrOrDomain}]:${this.data.endpoint.port}`).width('100%').TagContentStyle()
        } else {
          Text(`${this.data.endpoint.ipStrOrDomain}:${this.data.endpoint.port}`).width('100%').TagContentStyle()
        }
      }

      // 仅域名时展示解析偏好（只读）、填写的解析 DNS 与解析测试
      if (this.data.endpoint.type == SiteUrlType.Domain) {
        Column({ space: ConfigColumnSpace }) {
          Text($r('app.string.common_dns_preference')).width('100%').TagStyle()
          Text(dnsModeDesc(getDnsMode(this.data.endpoint))).width('100%').TagContentStyle()
        }
        // 填写了才有这一行（没填时连接时只直查权威服务器）
        if (getResolveDnsServers(this.data.endpoint).length > 0) {
          Column({ space: ConfigColumnSpace }) {
            Text($r('app.string.pre_resolve_dns')).width('100%').TagStyle()
            Text(getResolveDnsServers(this.data.endpoint).join(', ')).width('100%').TagContentStyle()
          }
        }

        Row() {
          Button($r('app.string.common_dns_test'), { type: ButtonType.Normal })
            .fontSize('14fp')
            .fontColor(Color.White)
            .backgroundColor($r('app.color.wg_new_card_item_select_color'))
            .borderRadius('8vp')
            .height('32vp')
            .padding({ left: '16vp', right: '16vp' })
            .onClick(() => {
              this.vm.testPeerDnsResolve(this.getUIContext(), this.index)
            })
        }
        .width('100%')

        // 解析结果纵向三行（本地、权威、采用），每行标出答案来自哪个 DNS 服务
        if (this.vm.peerDnsTestRows[this.index]) {
          DnsTestResultView({ rows: this.vm.peerDnsTestRows[this.index] })
        }
      }

      if (this.vm.isVpnOpen && this.data.endpoint.type == SiteUrlType.Domain
        && this.vm.connectedIps[this.index]) {
        Column({ space: ConfigColumnSpace }) {
          Text($r('app.string.pre_current_ip')).width('100%').TagStyle()
          Text(this.vm.connectedIps[this.index]).width('100%').TagContentStyle()
        }
      }

      Column({ space: ConfigColumnSpace }) {
        Text($r('app.string.pre_keepalive')).width('100%').TagStyle()
        if (this.data.keepaliveInterval) {
          Text(AppStrings.f('pre_keepalive_every', `${this.data.keepaliveInterval ?? 0}`)).width('100%').TagContentStyle()
        } else {
          Text($r('app.string.pre_keepalive_off')).width('100%').TagContentStyle()
        }
      }

      if (this.vm.isVpnOpen) {
        Column({ space: ConfigColumnSpace }) { //  动态数据
          Text($r('app.string.common_field_traffic')).width('100%').TagStyle()
          Text(AppStrings.f('pre_traffic_rx_tx', this.vm.receiveData(this.index), this.vm.sendData(this.index)))
            .width('100%')
            .TagContentStyle()
        }
      }

    }
    .cardBackgroundStyle()
  }
}

@Extend(Text)
function TagStyle() {
  .fontSize('13fp')
  // .fontColor($r('app.color.tag'))
}

@Extend(Text)
function TagContentStyle() {
  .fontSize('18fp')
  .layoutGravity(LocalizedAlignment.START)
  .align(Alignment.Start)
}

@Extend(Text)
function TextOnlyLineEllipsisStyle() {
  .maxLines(1)
  .ellipsisMode(EllipsisMode.END)
  .wordBreak(WordBreak.BREAK_ALL)
  .textOverflow({ overflow: TextOverflow.Ellipsis })
}

@Builder
function MyBuilderFunction(): void {
}

@ComponentV2
struct SwiperTitleLineView {
  @Param leftTag?: string = undefined
  @Param rightTag?: string = undefined
  @BuilderParam childView: () => void = MyBuilderFunction

  build() {
    Column() {
      Row() {
        if (this.leftTag) {
          Row() {
            SymbolGlyph($r('sys.symbol.left_turn'))
              .fontColor([$r('app.color.symbol_color')])
            Text(this.leftTag)
          }
        }
        Blank().layoutWeight(1)
        if (this.rightTag) {
          Row() {
            Text(this.rightTag)
            SymbolGlyph($r('sys.symbol.right_turn'))
              .fontColor([$r('app.color.symbol_color')])
          }
        }
      }
      .width('100%')
      .padding({
        left: '16vp',
        right: '16vp',
        top: '8vp',
        bottom: '8vp',
      })
      .layoutWeight(0)

      Row() {
        this.childView()
      }
      .width('100%')
      .height('100%')
      .layoutWeight(1)
    }
  }
}

// 日期格式跟随系统区域（多语言）：不硬编码 locale
const date_format = new Intl.DateTimeFormat(i18n.System.getSystemLocaleInstance().toString(), {});

/**
 * 预览配置界面的 Stream 流 日志
 */
@ComponentV2
export struct WGConfigPreViewStreamLogView {
  @Param @Require vm: WGConfigPreViewModel;
  listener = WireGuard.event.subscribeVpnStreamLogs((log) => {
    this.vm.updateLogViewData(log, this.logSort.on)
  })

  aboutToDisappear(): void {
    this.listener.cancel()
  }

  @Local logSort: IconSwitchBtnParam = new IconSwitchBtnParam(true,
    { tag: "正序", res: $r('sys.symbol.chevron_down_2_circle') },
    { tag: "倒叙", res: $r('sys.symbol.chevron_up_2_circle') },
    (on) => {
      LLog.info(TAG, `改变排序：${on}`)
      // this.vm.logData.logs = this.vm.logData.logs.reverse()
      this.vm.logData.logs.sort((a, b) => {
        return a.timestamp - b.timestamp;
      })
    }
  )

  build() {
    Column() {
      Row() {
        Blank().layoutWeight(1)
        this.buildFunItem(this.logSort)
      }
      .width('100%')
      .layoutWeight(0)
      .padding({ left: '16vp', right: '16vp' })

      if (this.vm.logData.logs.length == 0) {
        Stack() {
          Text($r('app.string.pre_no_logs'))
        }
        .width('100%')
        .height('100%')
      } else {

        List() {
          Repeat(this.vm.logData.logs)
            .each((item) => {
              this.buildRow(item.item)
            })
            .virtualScroll({ totalCount: this.vm.logData.logs.length })
        }
        .width('100%')
        .height('100%')
        .layoutWeight(1)
      }
    }

  }

  @Builder
  buildFunItem(param: IconSwitchBtnParam) {
    Column({ space: '4vp' }) {
      SymbolGlyph(param.param.res)
        .fontSize('24fp')
      Text(param.param.tag)
        .fontSize('10fp')
    }
    .padding('8vp')
    .onClick(() => {
      param.on = !param.on;
    })
  }

  @Builder
  buildRow(log: StreamLogMessage) {
    Row({ space: '8vp' }) {
      Text(`${Timestamp.from(log.timestamp).format('yyyy-MM-dd HH:mm:ss SSS')}`).layoutWeight(0)
      Text(`${log.peerIndex + 1}`).layoutWeight(0)
      Text(log.direction == StreamDirection.RECEIVE ? $r('app.string.pre_dir_rx') : $r('app.string.pre_dir_tx')).layoutWeight(0)
      Text(this.getMessageTypeString(log.messageType)).layoutWeight(0)
    }
    .padding({
      left: '8vp',
      right: '8vp',
    })
  }

  getMessageTypeString(type: MessageType): ResourceStr {
    switch (type) {
      case MessageType.HANDSHAKE_INITIATION:
        return $r('app.string.pre_hs_init')
      case MessageType.HANDSHAKE_RESPONSE:
        return $r('app.string.pre_hs_resp')
      case MessageType.HANDSHAKE_COOKIE:
        return "Cookie"
      case MessageType.DATA:
        return $r('app.string.pre_data')
      default:
        return $r('app.string.pre_unknown')
    }
  }
}


