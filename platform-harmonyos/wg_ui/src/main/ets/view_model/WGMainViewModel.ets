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
import WgConfigTable from 'wg_tunnel/src/main/ets/model/db/table/WgConfigTable';
import { WireGuard } from 'wg_tunnel/src/main/ets/model/WGHelper';
import { LLog } from 'wg_tunnel/src/main/ets/tools/LLog';
import { UIContext } from '@ohos.arkui.UIContext';
import { generateBarcode, scanBarcode, scanCore } from '@kit.ScanKit';
import { image } from '@kit.ImageKit';
import { SortColumnName, WGConf, WGDBConf, MessageType, StreamLogMessage } from 'wg_tunnel';
import { vpnToggleService, vpnToggleState } from './VpnToggleService';
import { picker } from '@kit.CoreFileKit';
import pasteboard from '@ohos.pasteboard';
import { requestClipboardReadPermission } from '../model/ClipboardPermission';
import { common } from '@kit.AbilityKit';
import WGAppException from 'wg_tunnel/src/main/ets/error/WGAppException';
import { AppErrorCode } from 'wg_tunnel/src/main/ets/error/AppErrorCode';
import { PersistenceV2, UIUtils } from '@kit.ArkUI';
import { AppStrings } from '../utils/AppStrings';

const TAG = "主页"

/**
 * 剪贴板配置读取结果
 *
 * - conf 有值：解析成功，可直接进确认弹窗落库
 * - looksLikeConf=true 且 conf 无值：文本含 [Interface]/[Peer] 段头（是一份配置），
 *   但参数短缺/非法——error 携带 C 层 validateConf 的详细校验信息（如
 *   "Interface PrivateKey 不能为空"、"Peer Endpoint 端口无效，范围应为 1-65535"）
 * - 其余：剪贴板空/无文本/与配置无关的杂文本
 */
export interface ClipboardConfResult {
  conf?: WGConf;
  looksLikeConf: boolean;
  error?: string;
  /** 剪贴板读取权限被拒（仅 uiContext 路径申请权限被拒时置位） */
  noPermission?: boolean;
}

/**
 * 主页数据持有
 */
@ObservedV2
export default class WGMainViewModel {
  nav: NavPathStack = new NavPathStack();
  @Trace wgList: MainItemData[] = [];
  @Trace qrCodePixelMap?: image.PixelMap;
  @Trace uiConfig: MainUiConfig
  /** 运行中配置的会话累计下载（列表行开关左侧展示，1s节流刷新） */
  @Trace runRxText: string = '0 B';
  /** 运行中配置的会话累计上传 */
  @Trace runTxText: string = '0 B';
  /** 各Peer最新流日志（sc.receiveTotal/sendTotal为会话累计值，取最新一条求和即总量） */
  private runTrafficLatest: Map<number, StreamLogMessage> = new Map();

  constructor(nav?: NavPathStack) {
    this.uiConfig = PersistenceV2.globalConnect({
      // 定义持久化的数据类型
      type: MainUiConfig,
      // 定义默认构造器，返回时需要调用makeObserved，才能实现自动持久化
      defaultCreator: () => UIUtils.makeObserved(new MainUiConfig())
    })!;
    if (nav) {
      this.nav = nav;
    }
  }

  get isEmptyList(): boolean {
    return this.wgList.length == 0;
  }

  /**
   * 加载配置数据
   */
  async loadConfigs() {
    try {
      await this.loadMainDataForDB()
    } catch (e) {
      if ("数据库连接未建立" == (e as Error).message) {
        // 等待一段时间秒，一般是初始化好了
        setTimeout(async () => {
          try {
            // 不自调，防止死锁，最多重试一次
            await this.loadConfigs()
          } catch (err) {
            LLog.error(TAG, err)
          }
        }, 100)
        return
      }
      LLog.error(TAG, e)
    }
  }

  /**
   * 从数据库加载数据
   */
  private async loadMainDataForDB() {
    LLog.info(TAG, `去加载数据`)
    this.wgList = WireGuard.helper.config.allConfig({
      sortAsc: this.uiConfig.listSortAsc,
      sortColumn: this.uiConfig.sortColumn,
    }).map((it) => {
      return new MainItemData(this, it);
    })
    LLog.info(TAG, `加载 ${this.wgList.length} 条数据`)
  }

  async deleteConfig(index: number, item: MainItemData) {
    // 数据库删除
    WireGuard.helper.config.deleteConfig(item.id);
    // 移除数据
    this.wgList.splice(index, 1)
  }

  scanQRCodeAdd(context: UIContext): Promise<WGConf> {
    return scanBarcode.startScanForResult(context.getHostContext(), {
      scanTypes: [scanCore.ScanType.QR_CODE],
      enableMultiMode: true,
      enableAlbum: true
    })
      .then((data: scanBarcode.ScanResult) => {
        LLog.info(TAG, `扫描结果：${data.originalValue}`)
        return WireGuard.readWgConf(data.originalValue)
      })
  }

  /**
   * 读取剪贴板并尝试按WireGuard配置解析（主页"从剪贴板读取"入口）
   *
   * 段头启发式：C 层解析器对无 [Interface]/[Peer] 段头的杂文本会丢弃全部行、
   * 最终同样在 validateConf 抛"PrivateKey 不能为空"——不能只凭异常区分
   * "是配置但缺参"与"根本不是配置"。这里先用段头判定 looksLikeConf，
   * 是配置时把 C 层详细校验信息透出给调用方展示。
   *
   * 权限：READ_PASTEBOARD 为 user_grant，未授权直接读会失败——
   * 传 uiContext（用户主动点击路径）时先弹一次系统授权再读；
   * 不传（菜单标签探测路径）不弹窗打扰，读不到按未识别处理。
   *
   * @param uiContext 点击路径传入用于申请剪贴板权限；探测路径省略
   * @returns 解析结果（见 ClipboardConfResult），不抛出
   */
  async readWGConfFromClipboard(uiContext?: UIContext): Promise<ClipboardConfResult> {
    const result: ClipboardConfResult = { looksLikeConf: false };
    if (uiContext !== undefined) {
      const context = uiContext.getHostContext() as common.UIAbilityContext;
      const granted = await requestClipboardReadPermission(context);
      if (!granted) {
        result.noPermission = true;
        return result;
      }
    }
    let text: string | undefined;
    try {
      const board = pasteboard.getSystemPasteboard();
      if (!(await board.hasData())) {
        return result;
      }
      text = (await board.getData()).getPrimaryText();
    } catch (e) {
      LLog.info(TAG, `剪贴板读取失败: ${e instanceof Error ? e.message : String(e)}`);
      return result;
    }
    if (!text || text.trim().length === 0) {
      return result;
    }
    // 真实配置必含段头（大小写不敏感）；含 [Peer] 也算（可能只复制了 Peer 片段）
    result.looksLikeConf = /\[interface\]/i.test(text) || /\[peer\]/i.test(text);
    try {
      result.conf = await WireGuard.readWgConf(text);
    } catch (e) {
      result.error = e instanceof Error ? e.message : String(e);
      LLog.info(TAG, `剪贴板配置解析失败(looksLikeConf=${result.looksLikeConf}): ${result.error}`);
    }
    return result;
  }

  makeQRCode(content: string, showListener: (clearCache: () => void) => void) {
    generateBarcode.createBarcode(content, {
      scanType: scanCore.ScanType.QR_CODE,
      height: 400,
      width: 400
    }).then((data: image.PixelMap) => {
      this.qrCodePixelMap = data;
      showListener(() => {
        // 结束后释放内存
        this.qrCodePixelMap = undefined;
      });
    })
      .catch((e: BusinessError) => {
        LLog.error(TAG, { error: e, message: "生成二维码异常" })
      })
  }

  /**
   * @throws 解析异常
   */
  async readWGConfForSystemFile(uiContext: UIContext): Promise<WGConf | WGConf[]> {
    const documentSelectOptions = new picker.DocumentSelectOptions();
    documentSelectOptions.maxSelectNumber = 1; // 最多选择n个文件
    // // 指定选择的文件或者目录的URI（可选）
    // documentSelectOptions.defaultFilePathUri = "file://docs/storage/Users/currentUser/test";
    // 选择文件的后缀类型过滤（可选），例如只显示.txt和.pdf
    // documentSelectOptions.fileSuffixChoices = ['文档|.conf'];
    documentSelectOptions.fileSuffixFilters = ['WireGuard配置|.conf', 'WireGuard导出的压缩包|.zip'];

    let context = uiContext.getHostContext() as common.UIAbilityContext;
    const documentViewPicker = new picker.DocumentViewPicker(context);
    const uris: Array<string> = await documentViewPicker.select(documentSelectOptions)
    if (uris.length != 1) {
      throw new WGAppException({
        type: 'CodeError',
        code: AppErrorCode.SYSTEM_SELECT_FILE_COUNT_ZERO,
        message: "未选择到指定文件"
      })
    }
    const resUrl = uris[0];
    LLog.info(TAG, `选择导入的资源：${resUrl}`)

    return await WireGuard.tools.loadFileToConfigsToDb(uiContext.getHostContext()!, resUrl)
  }

  /**
   * 根据VPN状态广播刷新每行开关显示
   *
   * 行开关跟随"用户意图"(isSwitchOpen+switchConfigId)：
   * - 点击开启后意图立即置true → 行开关立即为开，不受VPN启动过程中的中间广播(running=false)影响
   * - 只有明确启动异常/VPN进程关闭/用户主动关闭(intent回false) → 行开关才为关
   * @param dto VPN状态DTO（sync已完成，此处以本地意图为准刷新行显示）
   */
  /**
   * 按本地意图刷新所有行开关显示（纯显示写入，不产生任务）
   *
   * 行开关唯一状态源 = StatusConfig 的 isSwitchOpen + switchConfigId：
   * 点击（switchOn/OffIntent）、异常回滚（状态机 switchOffIntent）后调用本方法同步显示。
   */
  refreshRowStates() {
    const state = WireGuard.config.status.getConfig();
    const openId = state.isSwitchOpen ? state.switchConfigId : undefined;
    for (let item of this.wgList) {
      item.open = openId != undefined && item.id == openId;
    }
    LLog.info(TAG, `刷新行开关: switchIntent=${state.isSwitchOpen}/${state.switchConfigId}`);
  }

  closeOther(id: number) {
    for (let item of this.wgList) {
      if (item.id != id) {
        item.open = false;
      }
    }
  }

  /**
   * 流入一条流日志（主页运行行流量展示用）
   *
   * 只缓存最新一条/Peer（计数器为会话累计值）；Socket异常事件无统计意义，跳过。
   * 文本刷新由UI每秒tick调用 refreshRunTrafficText 节流，避免高频日志频繁刷UI。
   */
  updateRunTraffic(log: StreamLogMessage) {
    if (log.messageType === MessageType.SOCKET_ERROR) {
      return;
    }
    this.runTrafficLatest.set(log.peerIndex, log);
  }

  /** 汇总各Peer最新累计值并刷新文本（1s节流） */
  refreshRunTrafficText() {
    let rx = 0;
    let tx = 0;
    this.runTrafficLatest.forEach((log) => {
      rx += log.sc.receiveTotal;
      tx += log.sc.sendTotal;
    });
    this.runRxText = WireGuard.Tools.bytesToString(rx);
    this.runTxText = WireGuard.Tools.bytesToString(tx);
  }

  /** 会话边界（新会话开启/VPN停止）清空累计展示 */
  resetRunTraffic() {
    this.runTrafficLatest.clear();
    this.runRxText = '0 B';
    this.runTxText = '0 B';
  }

  /**
   * 改变Vpn配置（已废弃独立实现，逻辑统一到 VpnToggleService.requestVpnToggle，
   * 由 MainItemData.openChange 的点击守卫路径调用）
   */

  preLoadDatas() {
    this.wgList = [];
    for (let index = 0; index < 10; index++) {
      this.wgList.push(new MainItemData(this, {
        name: `test-${index}`,
        createdAt: new Date(Date.now()),
        updatedAt: new Date(Date.now()),
      }))
    }
  }

  @Monitor("uiConfig.listSortAsc", "uiConfig.listShowSimple", "uiConfig.sortColumn",)
  async change() {
    this.loadConfigs()
  }
}

/**
 * 主页每行数据
 */
@ObservedV2
export class MainItemData {
  private vm: WGMainViewModel
  name: string;
  @Trace open: boolean = false;
  @Trace toggleEnable: boolean = true;
  /** 删除动效进行中：行内容淡出但占位保留，粒子播完后才从列表移除补位 */
  @Trace deleting: boolean = false;
  data: WgConfigTable
  private isClick = false

  constructor(vm: WGMainViewModel, data: WgConfigTable) {
    this.vm = vm;
    this.data = data;
    this.name = data.name!;
    // 行开关初始跟随用户意图：开关开且意图配置ID匹配
    const state = WireGuard.config.status.getConfig();
    this.open = state.isSwitchOpen && state.switchConfigId == this.id;
  }

  get id(): number {
    return this.data.id!;
  }

  /**
   * 事务进行中的状态文案（开启中/关闭中/切换中）：
   * 仅本行是当前事务目标时显示；idle或非目标行返回undefined不渲染
   */
  get busyLabel(): string | undefined {
    const s = vpnToggleState;
    if (s.phase === 'idle' || s.targetId !== this.id) {
      return undefined;
    }
    return s.phase === 'starting' ? '开启中' : s.phase === 'stopping' ? '关闭中' : '切换中';
  }

  onClick() {
    this.isClick = true
  }

  /**
   * 行开关点击处理（第一道闸门：isClick 手势守卫——仅真实点击进入，
   * 程序性赋值引发的 onChange 因标记 false 空跑返回）
   */
  openChange(context: UIContext, isOn: boolean) {
    if (this.isClick) {
      this.isClick = false
      this.toggleEnable = false;
      // 解析配置并交统一执行器：意图先行 → 联动刷新(纯显示) → id校验后执行
      let config = JSON.parse(this.data.config!) as WGDBConf;
      // 本路径直接解析原始表数据，绕过 DAO 解析入口——显式补一次黑白名单旧参数自动迁移
      config = WireGuard.helper.config.migrateAppFilterMode(this.id, config);
      vpnToggleService.requestVpnToggle(context, this.id, isOn, config,
        () => {
          this.vm.refreshRowStates();
        },
        () => {
          this.toggleEnable = true;
        });
    }
  }
}


@ObservedV2
export class MainUiConfig {
  @Trace listSortAsc: boolean = false;
  @Trace listShowSimple: boolean = true;
  @Trace sortColumn: SortColumnName = SortColumnName.create_time

  /** 当前排序列的本地化名称（标题栏菜单/toast 共用；i18n 前曾硬编码中文） */
  getColumnName(): string {
    switch (this.sortColumn) {
      case SortColumnName.config_name:
        return AppStrings.s('main_column_config_name')
      case SortColumnName.update_time:
        return AppStrings.s('main_column_update_time')
      case SortColumnName.create_time:
      default:
        return AppStrings.s('main_column_create_time')
    }
  }

  sortColumnToNext() {
    switch (this.sortColumn) {
      case SortColumnName.config_name:
        this.sortColumn = SortColumnName.update_time
        break
      case SortColumnName.update_time:
        this.sortColumn = SortColumnName.create_time
        break
      case SortColumnName.create_time:
      default:
        this.sortColumn = SortColumnName.config_name
    }
    LLog.info(TAG, `this.sortColumn=${this.sortColumn}`)
  }
}