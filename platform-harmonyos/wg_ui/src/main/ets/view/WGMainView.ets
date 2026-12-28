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
import WGMainViewModel, { MainItemData } from '../view_model/WGMainViewModel';
import { vpnToggleState } from '../view_model/VpnToggleService';
import { ComponentContent, promptAction } from '@kit.ArkUI';
import { LLog } from 'wg_tunnel/src/main/ets/tools/LLog';
import { WireGuardNav } from '../model/WireGuardNav';
import { QRCodeNewConfig, QRCodeNewConfig as QRCodeNewParams, QRCodeNewWGConfDialog } from './QRCodeNewWGConfDialog';
import { WGConf, WireGuard, vpnRunStatusState, VpnRunStatusState, VpnRunPhase, StreamLogMessage, VpnEventTag, WGSettingsPrefs, vpnStatusTextsFromResources } from 'wg_tunnel';
import { cardMaterial, floatingMaterial, supportsImmersiveMaterial } from '../ui/WGImmersiveMaterial';
import { WGTitleAction, WGTitleBar } from '../ui/WGTitleBar';
import { ReviewGuide } from '../model/ReviewGuideManager';
import { common } from '@kit.AbilityKit';
import { AppStrings } from '../utils/AppStrings';
import BuildProfile from '../../../../BuildProfile';
import { FestivalKind, festivalBannerState, festivalDayKey, matchFestival } from '../utils/FestivalUtil';

const TAG = "WG主页";

/** 评论引导应用侧门槛：每累计N次连接成功（含切换配置）展示一次系统评论弹窗 */
const REVIEW_CONNECT_THRESHOLD = 3;

/** 鸿蒙7内嵌卡片行：沉浸光感玻璃卡（API26+）+ 系统圆角档 + 行间距；<26 回落系统卡片底色 */
@Extend(ListItem)
function mainRowCardStyle() {
  .backgroundColor(supportsImmersiveMaterial()
    ? $r('app.color.wg_card_glass_tint')
    : $r('sys.color.comp_background_primary'))
  .systemMaterial(cardMaterial())
  .borderRadius($r('sys.float.corner_radius_level4'))
  .margin({ bottom: '8vp' })
}

/** 删除粒子消散覆盖层的定位（vp，相对主页根Stack） */
interface WgDeleteFx {
  left: number;
  top: number;
  width: number;
  height: number;
}

/**
 * 删除消散粒子：对齐系统消除动效的"细腻烟尘"质感——小颗粒、高密度、
 * 快速淡出、轻微上飘（acceleration 向上），两层发射器叠加层次：
 * 1) 细尘层：radius 1、量大约 420，高速射出后 450±150ms 消散（覆盖行主体）；
 * 2) 主消散层：radius 2、量约 160，慢速漂散 650±250ms（余韵拖尾）。
 * 颜色在删除红与中性灰间随机插值，深浅色均可读；一次性爆发窗口 ≤0.15s。
 */
function buildDeleteDissolveParticle(): ParticleOptions<ParticleType, ParticleUpdater,
  ParticleUpdater, ParticleUpdater, ParticleUpdater, ParticleUpdater, ParticleUpdater>[] {
  return [
    {
      emitter: {
        particle: {
          type: ParticleType.POINT,
          config: { radius: 1 },
          count: 420,
          lifetime: 450,
          lifetimeRange: 150
        },
        emitRate: 4800,
        shape: ParticleEmitterShape.RECTANGLE,
        position: ['50%', '50%'],
        size: ['100%', '100%']
      },
      velocity: { speed: [30, 90], angle: [-180, 180] },
      acceleration: { speed: { range: [20, 30] }, angle: { range: [-100, -80] } }, // 轻微上飘（烟尘感）
      color: { range: ['#FFE84026', '#FFBBBBBB'] },
      opacity: { range: [0.4, 0.9] },
      scale: { range: [0.5, 1.0] }
    },
    {
      emitter: {
        particle: {
          type: ParticleType.POINT,
          config: { radius: 2 },
          count: 160,
          lifetime: 650,
          lifetimeRange: 250
        },
        emitRate: 1800,
        shape: ParticleEmitterShape.RECTANGLE,
        position: ['50%', '50%'],
        size: ['100%', '100%']
      },
      velocity: { speed: [15, 60], angle: [-180, 180] },
      acceleration: { speed: { range: [12, 24] }, angle: { range: [-100, -80] } },
      color: { range: ['#FFE84026', '#FFBBBBBB'] },
      opacity: { range: [0.3, 0.8] },
      scale: { range: [0.4, 1.0] }
    }
  ];
}

@Builder
export function NavWGMainPage() {
  WGMainViewNavDest();
}

@Preview
@ComponentV2
struct MainViewPreview {
  @Local vm: WGMainViewModel = new WGMainViewModel();

  aboutToAppear(): void {
    this.vm.preLoadDatas();
  }

  build() {
    WGMainViewNavDest({
      previewVM: this.vm
    })
  }
}

@ComponentV2
export struct WGMainViewNavDest {
  @Param nav: NavPathStack = new NavPathStack();
  @Param previewVM: WGMainViewModel = new WGMainViewModel(this.nav);
  @Local vm: WGMainViewModel = this.previewVM;
  // 好评引导：监听全局VPN状态phase的连接成功沿（AppStorageV2单例经@Local接入@Monitor）
  @Local vpnStatus: VpnRunStatusState = vpnRunStatusState;
  // 节日祝福：当天命中的真实节日（进页时定一次）+ 当前语言的两条文案
  // （会话内隐藏状态在 festivalBannerState 单例，debug 清除按钮能跨页复位）
  @Local todayFestival: FestivalKind | null = null;
  @Local festivalTextNewYear: string = '';
  @Local festivalTextSpring: string = '';
  private mainPageVisible: boolean = true;
  private reviewAskTimer?: number;

  aboutToAppear(): void {
    this.refreshFestival();
  }

  aboutToDisappear(): void {
    if (this.reviewAskTimer != undefined) {
      clearTimeout(this.reviewAskTimer);
      this.reviewAskTimer = undefined;
    }
  }

  /**
   * VPN连接成功沿（非CONNECTED → CONNECTED，含首次开启与切换配置）：
   * 连接成功累计+1；应用侧门槛=累计3次展示一次+每天最多一次（持久化），
   * 系统官方频控（每版本一次/距上次评分满一年/弹窗次数上限）继续在外层兜底。
   */
  @Monitor('vpnStatus.phase')
  onVpnPhaseChange(mon: IMonitor): void {
    const now = mon.value<VpnRunPhase>()?.now;
    const before = mon.value<VpnRunPhase>()?.before;
    if (now === VpnRunPhase.CONNECTED && before !== VpnRunPhase.CONNECTED) {
      const streak = WGSettingsPrefs.getReviewConnectStreak() + 1;
      WGSettingsPrefs.setReviewConnectStreak(streak);
      if (streak >= REVIEW_CONNECT_THRESHOLD) {
        this.scheduleReviewAsk(streak);
      }
    }
  }

  /**
   * 延迟3秒评估并拉起系统评论弹窗（应用侧门槛通过才调官方API）：
   * 延迟避开连接瞬间的UI变化；离开主页则本次不展示（计数保留）。
   */
  private scheduleReviewAsk(streak: number): void {
    if (this.reviewAskTimer != undefined) {
      clearTimeout(this.reviewAskTimer);
    }
    this.reviewAskTimer = setTimeout((): void => {
      this.reviewAskTimer = undefined;
      if (!this.mainPageVisible) {
        return; // 本次不展示，streak已达标保留，下次连接成功沿再评估
      }
      // 每天最多展示一次（本地时区日期）
      const d = new Date();
      const today = `${d.getFullYear()}-${d.getMonth() + 1}-${d.getDate()}`;
      if (WGSettingsPrefs.getReviewLastShowDay() === today) {
        return;
      }
      // 记账前置：调用官方API即算本次展示（无论系统侧结果如何），streak清零
      WGSettingsPrefs.setReviewLastShowDay(today);
      WGSettingsPrefs.setReviewConnectStreak(0);
      const ui = this.getUIContext();
      const abilityContext = ui.getHostContext() as common.UIAbilityContext;
      ReviewGuide.requestComment(abilityContext, ui)
        .catch((e: BusinessError): void => {
          LLog.warn(TAG, { error: e, message: '系统评论弹窗拉起失败' });
        });
    }, 3000);
  }

  /**
   * 节日祝福：判定当天节日并取当前语言的文案。
   * 进页与设置页返回（onShown）时刷新——语言切换后文案跟随。
   */
  private refreshFestival(): void {
    const now = new Date();
    this.todayFestival = matchFestival(now);
    this.festivalTextNewYear = AppStrings.f('festival_new_year', `${now.getFullYear()}`);
    this.festivalTextSpring = AppStrings.s('festival_spring');
  }

  /** 某条节日横幅是否显示：当天真实节日（今天没点过×）或 debug 预览开关打开 */
  private festivalVisible(kind: FestivalKind): boolean {
    const hidden = kind === 'new_year' ? festivalBannerState.hiddenNewYear : festivalBannerState.hiddenSpring;
    if (hidden) {
      return false;
    }
    if (this.todayFestival === kind
      && WGSettingsPrefs.getFestivalGreetingDismissedDay() !== festivalDayKey(new Date())) {
      return true;
    }
    // debug 预览：无视日期强制展示（release 构建恒不生效）
    return BuildProfile.DEBUG && festivalBannerState.preview;
  }

  /** 点×关闭：本会话内不再显示；真实节日当天的关闭才记账（预览关闭不影响真实展示） */
  private dismissFestival(kind: FestivalKind): void {
    if (kind === 'new_year') {
      festivalBannerState.hiddenNewYear = true;
    } else {
      festivalBannerState.hiddenSpring = true;
    }
    if (this.todayFestival === kind) {
      WGSettingsPrefs.setFestivalGreetingDismissedDay(festivalDayKey(new Date()));
    }
  }

  /**
   * 节日祝福横幅：标题栏下方、内容区上方。元旦/春节当天各显示一条祝福语；
   * debug 预览开关打开时无视日期同时展示两条（一次看全文案与样式）。
   */
  @LocalBuilder
  buildFestivalGreeting() {
    if (this.festivalVisible('new_year')) {
      this.festivalBannerItem(this.festivalTextNewYear, 'new_year')
    }
    if (this.festivalVisible('spring')) {
      this.festivalBannerItem(this.festivalTextSpring, 'spring')
    }
  }

  @LocalBuilder
  festivalBannerItem(text: string, kind: FestivalKind) {
    Row({ space: 8 }) {
      SymbolGlyph($r('sys.symbol.firework'))
        .fontSize(14)
        .fontColor([$r('app.color.wg_festival_banner_text')])
      Text(text)
        .fontSize(13)
        .fontColor($r('app.color.wg_festival_banner_text'))
        .textAlign(TextAlign.Start)
        .layoutWeight(1)
      SymbolGlyph($r('sys.symbol.xmark'))
        .fontSize(13)
        .fontColor([$r('app.color.wg_festival_banner_text')])
        .onClick(() => {
          this.dismissFestival(kind)
        })
    }
    .width('100%')
    .alignItems(VerticalAlign.Center)
    .padding({ left: 16, right: 16, top: 7, bottom: 7 })
    .backgroundColor($r('app.color.wg_festival_banner_bg'))
  }

  build() {
    NavDestination() {
      // 全自适应标题栏（手机/平板/PC）：系统标题栏关闭，右侧按钮随窗口断点
      // 自适应（窄屏纯图标→宽屏图标+文字→中档溢出收进「更多」），不再被压缩
      Column() {
        WGTitleBar({
          title: $r('app.string.app_name'),
          subtitle: $r('app.string.sub_title'),
          actions: this.buildTitleActions(),
          showBack: false
        })
        // 节日祝福：标题栏下方、内容区（含运行状态条）上方
        this.buildFestivalGreeting()
        WGMainView({ vm: this.vm }).layoutWeight(1)
      }
      .width('100%')
      .height('100%')
    }
    .onReady((info) => {
      // pathInfo 是 NavPathInfo（含路由名/参数），真实栈在 pathStack；
      // 误判 pathInfo 会导致 vm.nav 保持游离栈（当前靠 Index 注入兜底才可用）
      if (info.pathStack instanceof NavPathStack) {
        this.vm.nav = info.pathStack
      }
    })
    // 主页可见性：系统评论弹窗只在主页前台时拉起（被压栈期间 phase 沿到达也不打扰）
    .onShown(() => {
      this.mainPageVisible = true;
      // 设置页返回时刷新节日祝福（预览开关可能变了，语言也可能切换过）
      this.refreshFestival();
    })
    .onHidden(() => {
      this.mainPageVisible = false;
    })
    // 标题栏改自绘 WGTitleBar（根页面无返回键）；页面二级灰底衬托卡片行（深浅色自适应）
    .hideTitleBar(true)
    .backgroundColor($r('sys.color.background_secondary'))
  }

  /**
   * 标题栏动作清单（原 NavDestination.menus 5 项迁移，点击逻辑不变）。
   * 图标顺带换成表意符号（原 timer/timer/message 为占位不表意）：
   * 排序字段→sort、排序方向→arrow_up、显示信息→info_circle。
   * label 同时作为宽屏按钮文字与「更多」菜单项文案，走 $r 资源随语言切换。
   */
  private buildTitleActions(): WGTitleAction[] {
    const actions: WGTitleAction[] = [
      {
        key: 'refresh',
        label: $r('app.string.main_menu_refresh'),
        icon: $r('sys.symbol.arrow_2_circlepath'),
        action: () => {
          WireGuard.event.publishVpnStatusQuery();
          this.vm.loadConfigs().then(() => {
            try {
              this.getUIContext().getPromptAction().showToast({
                message: AppStrings.f('main_loaded_n', `${this.vm.wgList.length}`),
              })
            } catch (error) {
              LLog.error(TAG, error)
            }
          })
        }
      },
      {
        key: 'settings',
        label: $r('app.string.main_menu_settings'),
        icon: $r('sys.symbol.gearshape'),
        action: () => {
          WireGuardNav.navDescToWGSettingPreView(this.nav)
        }
      },
      {
        key: 'sort_column',
        label: $r('app.string.main_menu_sort_column'),
        // 菜单项文案带当前值（渲染栈内读 @Trace 状态，变化即重建刷新）
        dynamicLabel: (): string => {
          return AppStrings.f('main_menu_sort_column_fmt', this.vm.uiConfig.getColumnName());
        },
        icon: $r('sys.symbol.sort'),
        action: () => {
          this.vm.uiConfig.sortColumnToNext()
          this.getUIContext().getPromptAction().showToast({
            message: AppStrings.f('main_sorted_by', this.vm.uiConfig.getColumnName()),
          })
        }
      },
      {
        key: 'sort_dir',
        label: $r('app.string.main_menu_sort_dir'),
        dynamicLabel: (): string => {
          return AppStrings.f('main_menu_sort_dir_fmt',
            this.vm.uiConfig.listSortAsc ? AppStrings.s('main_sort_asc') : AppStrings.s('main_sort_desc'));
        },
        icon: $r('sys.symbol.arrow_up'),
        action: () => {
          this.vm.uiConfig.listSortAsc = !this.vm.uiConfig.listSortAsc
          this.getUIContext().getPromptAction().showToast({
            message: AppStrings.f('main_switched_to', this.vm.uiConfig.listSortAsc ? AppStrings.s('main_sort_asc') : AppStrings.s('main_sort_desc')),
          })
        }
      },
      {
        key: 'show_info',
        label: $r('app.string.main_menu_show_info'),
        dynamicLabel: (): string => {
          return AppStrings.f('main_menu_show_info_fmt',
            this.vm.uiConfig.listShowSimple ? AppStrings.s('main_info_simple') : AppStrings.s('main_info_detailed'));
        },
        icon: $r('sys.symbol.info_circle'),
        action: () => {
          this.vm.uiConfig.listShowSimple = !this.vm.uiConfig.listShowSimple
          this.getUIContext().getPromptAction().showToast({
            message: AppStrings.f('main_switched_to', this.vm.uiConfig.listShowSimple ? AppStrings.s('main_info_simple') : AppStrings.s('main_info_detailed')),
          })
        }
      },
    ];
    return actions;
  }
}

@Builder
function buildDialog(params: QRCodeNewParams) {
  QRCodeNewWGConfDialog({
    wgConf: params.wgConf,
  })
}


/**
 * WG主界面
 */
@ComponentV2
export struct WGMainView {
  @Param vm: WGMainViewModel = new WGMainViewModel();
  @Local isShow: boolean = true;
  @Local isSwipeActionDelete: boolean = false;
  @Local nowTick: number = Date.now();
  @Local deleteFx: WgDeleteFx | undefined = undefined;
  listScroller: ListScroller = new ListScroller();
  private tickTimer?: number;
  private deleteFxTimer?: number;
  /** 添加菜单（@Local+整体重建：识别态变化时换新数组驱动bindMenu刷新文案） */
  @Local funcBtn: MenuElement[] = [];
  /** 剪贴板当前是否识别到配置（决定"从剪贴板读取"项的括号文案） */
  private clipboardHasConf: boolean = false;

  /** 重建添加菜单项（剪贴板识别态变化后调用；V2下bindMenu动态文案靠换数组刷新） */
  private rebuildFuncBtn(): void {
    this.funcBtn = [
      {
        value: AppStrings.s('main_add_import_file'),
        action: () => {
          // 通过文件系统，读取配置文件，识别后添加到数据列表
          this.vm.readWGConfForSystemFile(this.getUIContext())
            .then((wgConf) => {
              if (wgConf instanceof Array) {
                LLog.info(TAG, `成功导入 ${wgConf.length} 个配置，无需弹窗。`)
                try {
                  this.getUIContext().getPromptAction()
                    .showToast({
                      message: AppStrings.f('main_imported_n', `${wgConf.length}`)
                    })
                } catch (error) {
                  LLog.error(TAG, error)
                }
              } else {
                this.newConfigDialog(wgConf);
              }
              this.vm.loadConfigs()
            })
            .catch((e: BusinessError) => {
              LLog.warn(TAG, e)
            })
        }
      },
      {
        value: AppStrings.s('main_add_scan'),
        action: () => {
          this.vm.scanQRCodeAdd(this.getUIContext())
            .then((wgConf) => {
              this.newConfigDialog(wgConf);
            })
            .catch((e: BusinessError) => {
              if (e.code == 1000500002) {
                LLog.info(TAG, "用户去取消了二维码扫描")
                return
              }
              LLog.error(TAG, {
                message: `code=${e.code}`
              , error: e
              })
              try {
                this.getUIContext().getPromptAction().showToast({
                  message: e.message
                })
              } catch (error) {
              }
            })
        }
      },
      {
        value: this.clipboardHasConf ? AppStrings.s('main_add_clipboard_has') : AppStrings.s('main_add_clipboard_empty'),
        action: () => {
          // 以点击时刻的剪贴板为准（标签可能滞后）：传uiContext先申请剪贴板权限（弹一次系统授权）
          this.vm.readWGConfFromClipboard(this.getUIContext())
            .then((r) => {
              let message: string | undefined;
              if (r.conf !== undefined) {
                this.newConfigDialog(r.conf);
                return;
              }
              if (r.noPermission === true) {
                message = AppStrings.s('main_clipboard_no_permission');
              } else if (r.looksLikeConf) {
                // 格式对得上但参数短缺/非法：透出 C 层 validateConf 的详细原因
                message = AppStrings.f('main_clipboard_invalid', r.error ?? AppStrings.s('main_clipboard_unknown'));
              } else {
                message = AppStrings.s('main_clipboard_not_found');
              }
              try {
                this.getUIContext().getPromptAction().showToast({ message: message });
              } catch (error) {
                LLog.error(TAG, error)
              }
            })
            .catch((e: BusinessError) => {
              LLog.warn(TAG, e)
            })
        }
      },
      {
        value: AppStrings.s('main_add_manual'),
        action: () => {
          WireGuardNav.navDescToNewWGConfigView(this.vm.nav, undefined, () => {
            this.vm.loadConfigs();
          });
        }
      },
    ];
  }

  /**
   * 刷新剪贴板配置识别状态，结果变化时重建菜单文案
   * 300ms兜底：剪贴板服务异常时不让调用方（如打开添加菜单）久等
   */
  private refreshClipboardConfState(): Promise<void> {
    const read = this.vm.readWGConfFromClipboard()
      .then((r): boolean => r.conf !== undefined)
      .catch((): boolean => false)
      .then((has: boolean): void => {
        if (has !== this.clipboardHasConf) {
          this.clipboardHasConf = has;
          this.rebuildFuncBtn();
        }
      });
    const deadline: Promise<void> = new Promise<void>((resolve: () => void): void => {
      setTimeout((): void => resolve(), 300);
    });
    return Promise.race<void>([read, deadline]);
  }
  vpnEvent = WireGuard.event.subscribeVpnChange((params) => {
    LLog.info(TAG, `配置读取: ${JSON.stringify(params)}`)
    // 【仅显示同步，不控制开关】行开关唯一状态源是本地意图(StatusConfig)。
    // 仅在VPN进程要关闭（异常/进程关闭，本地意图已被状态机置关）时同步一次显示
    if (params.vpnThreadRunning === false) {
      this.vm.refreshRowStates();
      this.vm.resetRunTraffic();
    }
    // 新会话开启（含热切换到新配置）：清空上一会话的累计流量展示
    if ((params.tag as VpnEventTag) === VpnEventTag.START_VPN) {
      this.vm.resetRunTraffic();
    }
  })
  // 运行行流量展示的数据管道：只更新vm缓存，文本由每秒tick节流刷新
  streamEvent = WireGuard.event.subscribeVpnStreamLogs((log: StreamLogMessage) => {
    this.vm.updateRunTraffic(log);
  })

  aboutToAppear(): void {
    this.rebuildFuncBtn();
    // 后台预热剪贴板识别态（不阻塞）：悬浮球点击时会再刷新保证标签准确
    this.refreshClipboardConfState();
    this.vm.loadConfigs();
    WireGuard.event.publishVpnStatusQuery();
    // 运行状态条"收/发X前"滚动刷新 + 运行行流量文本节流刷新（仅页面可见期间计时）
    this.tickTimer = setInterval(() => {
      this.nowTick = Date.now();
      this.vm.refreshRunTrafficText();
    }, 1000);
  }

  aboutToDisappear(): void {
    this.vpnEvent.cancel()
    this.streamEvent.cancel()
    if (this.tickTimer != undefined) {
      clearInterval(this.tickTimer);
      this.tickTimer = undefined;
    }
    if (this.deleteFxTimer != undefined) {
      clearTimeout(this.deleteFxTimer);
      this.deleteFxTimer = undefined;
    }
  }

  /**
   * 删除配置并播放粒子消散动效（播完再补位）：
   * 取被删行相对主页根Stack的坐标，在原位播放一次粒子爆发（约0.9s）；
   * 期间被删行内容快速淡出但占位保留（后续行不动），粒子播完后（~950ms）
   * 才从数据源移除并以收拢动画平滑补位；
   * 坐标取不到（页面瞬时重建等）时退化为直接删除。
   */
  private deleteWithFx(item: MainItemData): void {
    if (item.deleting) {
      return; // 动效进行中防重复触发
    }
    const ui = this.getUIContext();
    let fxPlayed = true;
    try {
      const row = ui.getComponentUtils().getRectangleById(`wg_cfg_row_${item.id}`);
      const root = ui.getComponentUtils().getRectangleById('wg_main_root');
      this.deleteFx = {
        left: ui.px2vp(row.windowOffset.x - root.windowOffset.x),
        top: ui.px2vp(row.windowOffset.y - root.windowOffset.y),
        width: ui.px2vp(row.size.width),
        height: ui.px2vp(row.size.height),
      };
    } catch (e) {
      fxPlayed = false;
      LLog.warn(TAG, `删除动效取行坐标失败，直接删除: ${e}`);
    }
    const idx = this.vm.wgList.findIndex(it => it.id === item.id);
    if (idx < 0) {
      return;
    }
    if (!fxPlayed) {
      ui.animateTo({ duration: 260, curve: Curve.EaseOut }, () => {
        this.vm.deleteConfig(idx, item);
      });
      return;
    }
    // 粒子层 900ms 后移除
    if (this.deleteFxTimer != undefined) {
      clearTimeout(this.deleteFxTimer);
    }
    this.deleteFxTimer = setTimeout(() => {
      this.deleteFx = undefined;
      this.deleteFxTimer = undefined;
    }, 900);
    // 被删行内容立即淡出（占位保留，后续行不动，粒子在原位播完）
    ui.animateTo({ duration: 120, curve: Curve.EaseOut }, () => {
      item.deleting = true;
    });
    // 粒子播完后（~950ms，覆盖最长寿命900ms）再移除数据，收拢动画平滑补位
    setTimeout(() => {
      const cur = this.vm.wgList.findIndex(it => it.id === item.id);
      if (cur < 0) {
        return;
      }
      this.getUIContext().animateTo({ duration: 300, curve: Curve.EaseOut }, () => {
        this.vm.deleteConfig(cur, item);
      });
    }, 950);
  }

  /** 状态条文案（nowTick驱动"收/发X前"响应式滚动；文案包按当前应用语言取值） */
  get runStatusText(): string {
    return vpnRunStatusState.buildStatusText(this.nowTick, 30 * 1000, 3 * 1000, vpnStatusTextsFromResources());
  }

  /**
   * 状态条颜色（深浅色资源自适应）：
   * 绿=已连接且心跳新鲜；橙=启动中/等待握手/心跳久远/关闭中；红=Socket异常；灰=关闭成功
   */
  get runStatusColor(): ResourceStr {
    const s = vpnRunStatusState;
    if (s.phase === VpnRunPhase.STOPPED) {
      return $r('app.color.wg_run_status_idle');
    }
    const socketErrorFresh = s.socketError !== '' && (this.nowTick - s.socketErrorTime) < 30 * 1000;
    if (socketErrorFresh) {
      return $r('app.color.wg_run_status_error');
    }
    const heartbeatStale = s.lastHeartbeatTime === 0 || (this.nowTick - s.lastHeartbeatTime) > 180 * 1000;
    if (s.phase === VpnRunPhase.STOPPING || !s.handshakeOk || heartbeatStale) {
      return $r('app.color.wg_run_status_warn');
    }
    return $r('app.color.wg_run_status_ok');
  }

  /**
   * 运行状态条：标题与配置列表之间的固定单行窗体
   * 展示VPN开关全链路的真实状态变化——启动VPN中→服务已启动等待握手→已发起握手→
   * 握手成功/已连接收发→关闭中→关闭成功（可见性由阶段+保鲜窗口决定）
   */
  @LocalBuilder
  buildRunStatusBanner() {
    if (vpnRunStatusState.isBannerVisible(this.nowTick)) {
      Row({ space: 8 }) {
        Circle({ width: 8, height: 8 })
          .fill(this.runStatusColor)
        Text(this.runStatusText)
          .fontSize(13)
          .fontColor(this.runStatusColor)
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
      }
      .width('100%')
      .alignItems(VerticalAlign.Center)
      .padding({ left: 16, right: 16, top: 7, bottom: 7 })
      .backgroundColor($r('app.color.wg_run_status_banner_bg'))
    }
  }

  build() {
    Stack() {
      if (this.vm.isEmptyList) {
        this.buildEmptyView()
      } else {
        Column() {
          this.buildRunStatusBanner()
          this.buildConfigListView()
        }
        .width('100%')
        .height('100%')
      }
      // 删除粒子消散覆盖层（定位到被删行原位置，粒子播完自动移除）
      if (this.deleteFx != undefined) {
        Particle({ particles: buildDeleteDissolveParticle() })
          .width(this.deleteFx.width)
          .height(this.deleteFx.height)
          .position({ x: this.deleteFx.left, y: this.deleteFx.top })
          .hitTestBehavior(HitTestMode.None)
      }
      Button() {
        SymbolGlyph($r('sys.symbol.plus'))
          .fontColor([$r('app.color.wg_float_button_svg_color')])
      }
      .width('45vp')
      .aspectRatio(1)
      // 鸿蒙7沉浸光感：API26+改ULTRA_THIN浮动件材质+半透明赋色背景。
      // 注意两点：①纯色页面上无赋色的超薄材质无内容可折射会完全隐形；
      // ②materialColor传$r资源实测不被材质滤镜解析，改用普通backgroundColor
      // 叠半透明色（FAQ：只有不透明背景会盖死材质，半透明=色调叠加，
      // 且$r深浅色自适应必然生效）；旧系统回落原浅青纯色
      .backgroundColor(supportsImmersiveMaterial()
        ? $r('app.color.wg_float_button_glass_tint') : $r(`app.color.wg_float_button_backgroud_color`))
      .borderRadius($r('sys.float.corner_radius_level5'))
      .systemMaterial(floatingMaterial())
      .layoutGravity(LocalizedAlignment.BOTTOM_END)
      .margin({ bottom: '32vp', right: "32vp" })
      // .position({ x: '80%', y: '85%' }) // 右下角位置
      .hitTestBehavior(HitTestMode.Block) // 阻塞父组件事件（原Transparent被此处覆盖，属无效代码已去重）
      .onClick((event: ClickEvent) => {
        // 开菜单前刷新剪贴板识别态（限时兜底），保证"从剪贴板读取"括号文案与剪贴板一致
        this.refreshClipboardConfState().finally(() => {
          animateToImmediately({ duration: 100 }, () => {
            this.isShow = true;
          })
        })
      })
      .bindMenu(this.isShow!!, this.funcBtn, {
        placement: Placement.Top,
      })
    }
    .id('wg_main_root')
    .width('100%')
    .height('100%')
  }

  @LocalBuilder
  buildConfigListView() {
    List({ scroller: this.listScroller }) {
      Repeat(this.vm.wgList)
        .each((it) => {
          ListItem() {
            MainItemView({ vm: this.vm, data: it.item, index: it.index })
              .id(`wg_cfg_row_${it.item.id}`)
              .opacity(it.item.deleting ? 0 : 1)
              .onClick(() => {
                WireGuardNav.navDescToWGConfigPreView(this.vm.nav, { id: it.item.id }, () => {
                  LLog.info(TAG, "onPop 从预览页返回，刷新列表")
                  this.vm.loadConfigs();
                });
              })
          }
          .mainRowCardStyle()
          .swipeAction({
            end: {
              builder: () => {
                this.itemEndFunsView(it);
              },
              onAction: () => {
                this.listScroller.closeAllSwipeActions();
                this.deleteWithFx(it.item);
              },
              onEnterActionArea: () => {
                this.isSwipeActionDelete = true;
              },
              onExitActionArea: () => {
                this.isSwipeActionDelete = false
              }
            },
            start: undefined,
          })
        })
        .virtualScroll({})
    }
    .width('100%')
    .layoutWeight(1)
    // 鸿蒙7内嵌卡片行：行自带卡片底/圆角，分割线由行间距替代
    .padding({ left: '12vp', right: '12vp', top: '4vp' })
  }

  /**
   * 空白界面时显示
   */
  @LocalBuilder
  buildEmptyView() {
    Text($r('app.string.main_empty_add'))
  }

  @Styles
  deleteStyle(){
    .width('120vp')
    .height('100%')

  }

  @LocalBuilder
  itemEndFunsView(it: RepeatItem<MainItemData>) {
    Row() {
      if (this.isSwipeActionDelete) {
        Text($r('app.string.main_swipe_release'))
          .textAlign(TextAlign.Center)
          .fontColor($r('app.color.swipe_delete_text_color'))
          .deleteStyle()
      } else {
        Text($r('app.string.main_swipe_delete'))
          .textAlign(TextAlign.Center)
          .fontColor($r('app.color.swipe_delete_text_color'))
          .deleteStyle()
          .onClick(() => {
            this.listScroller.closeAllSwipeActions();
            this.deleteWithFx(it.item);
          })
      }
    }.backgroundColor($r('app.color.swipe_delete_bg_color'))
  }

  newConfigDialog(wgConf: WGConf) {
    const contentNode = new ComponentContent(this.getUIContext(), wrapBuilder(buildDialog),
      { wgConf: wgConf } as QRCodeNewConfig
    );
    this.getUIContext()
      .getPromptAction()
      .openCustomDialogWithController(contentNode, new promptAction.DialogController(), {
        onDidDisappear: () => {
          // 重新加载数据
          this.vm.loadConfigs();
        }
      })
      .then(() => {
        LLog.info(TAG, "open 弹窗")
        contentNode.dispose()
      })
      .catch((e: BusinessError) => {
        LLog.info(TAG, e);
      })
  }
}

@ComponentV2
struct MainItemView {
  @Param @Require vm: WGMainViewModel
  @Param @Require data: MainItemData;
  @Param @Require index: number;

  build() {
    Row() {
      Column() {
        Text(`${this.data.name}`)
          .fontSize('18fp')
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
        if (!this.vm.uiConfig.listShowSimple) {
          Text(`createAt: ${this.data.data.createdAt}`)
            .fontSize('12fp')
            .maxLines(1)
            .textOverflow({ overflow: TextOverflow.Ellipsis })
        }
      }
      .alignItems(HorizontalAlign.Start)
      .layoutWeight(1)
      if (this.data.busyLabel != undefined) {
        Text(this.data.busyLabel)
          .fontSize('12fp')
          .fontColor($r('sys.color.font_tertiary'))
          .margin({ right: '8vp' })
      }
      // 运行中配置：开关左侧展示本会话累计下载/上传（vm每秒节流刷新）
      if (this.data.open) {
        Text(`↓${this.vm.runRxText} ↑${this.vm.runTxText}`)
          .fontSize('12fp')
          .fontColor($r('app.color.share_secondary_text'))
          .margin({ right: '8vp' })
      }
      Toggle({ type: ToggleType.Switch, isOn: this.data.open!! })
        .selectedColor($r('app.color.wg_theme_primary'))
        .size({
          width: '50vp',
          height: '28vp',
        })
        .onClick(() => {
          // 关闭其他开关
          this.vm.closeOther(this.data.id)
          this.data.onClick();
        })
        .enabled(this.data.toggleEnable && vpnToggleState.phase === 'idle')
        .onChange((isOn: boolean) => {
          this.data.openChange(this.getUIContext(), isOn);
        })
    }
    .padding({ left: '16vp', right: '16vp' })
    .width('100%')
    .constraintSize({ minHeight: '60vp' })
  }
}

