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
import { bundleManager, common } from '@kit.AbilityKit';
import { UIContext } from '@ohos.arkui.UIContext';
import pasteboard from '@ohos.pasteboard';
import { LLog, networkResidueState, vpnKeepAliveManager, WireGuard, WGSettingsPrefs, AppFilterMode, VpnEventTag, SubEventCancel } from 'wg_tunnel';
import fs from '@ohos.file.fs';
import { zlib } from '@kit.BasicServicesKit';
import { fileUri, picker } from '@kit.CoreFileKit';
import { ReviewGuide } from '../model/ReviewGuideManager';
import { REVIEW_MIN_CONNECTS } from '../model/ReviewAskPolicy';
import { openReviewAskDialog } from '../view/ReviewAskDialogContent';
import {
  dispatchFeaturesEnabledChanged,
  isCustomFeaturesEnabled,
  setCustomFeaturesEnabled,
} from '../custom/WGCustomGate';

const TAG = "设置界面"
const systemPasteboard: pasteboard.SystemPasteboard = pasteboard.getSystemPasteboard();
const wireguardSite = "https://www.wireguard.com/"
const wireguardPapersSite = "https://www.wireguard.com/papers/wireguard.pdf"
const myGitHubProjectSite = "https://github.com/CrazyLeoJay/CppLibrary-WireGuard/tree/master-harmonyos"
const myGitHubSite = "https://github.com/CrazyLeoJay"
const email = "crazyleojay@163.com"
// const OPEN_SOURCE_NOTICE = "https://github.com/CrazyLeoJay/CppLibrary-WireGuard/blob/master/NOTICE"
const OPEN_SOURCE_NOTICE = "https://raw.githubusercontent.com/CrazyLeoJay/CppLibrary-WireGuard/refs/heads/master/NOTICE"
const WG_VPN_HOME = "http://www.leojay.site/CppLibrary-WireGuard/"
const USER_GUIDE = "http://www.leojay.site/CppLibrary-WireGuard/wg-vpn/docs/#/%E4%BD%BF%E7%94%A8%E6%8C%87%E5%8D%97"

/**
 * 设置界面数据配置
 *
 * Created on 2026/4/21.
 * @author leojay`fu
 */
@ObservedV2
export default class WGSettingViewModel {
  nav: NavPathStack;
  /** VPN状态广播监听句柄（设置页可见期间刷新网络状态小字） */
  private statusChangeCancel?: SubEventCancel;
  @Trace appName: string = ""
  @Trace appVersion: string = ""
  @Trace developerMode: boolean = WGSettingsPrefs.getDeveloperMode();
  @Trace defaultFilterMode: number = WGSettingsPrefs.getDefaultFilterMode();
  /** 付费（定制）功能启用开关（仅debug调试设置可关，模拟免费版） */
  @Trace customFeaturesEnabled: boolean = isCustomFeaturesEnabled();
  email: string = email

  constructor(nav: NavPathStack) {
    this.nav = nav;
  }

  /**
   * 开始监听VPN状态广播（设置页可见期间）：
   * 开启/关闭/切换后自动刷新网络状态小字（VPN开关不触发物理网络事件，
   * 不订阅则小字停留在上次诊断结果）
   */
  startNetworkStatusWatch(): void {
    if (this.statusChangeCancel != undefined) {
      return;
    }
    this.statusChangeCancel = WireGuard.event.subscribeVpnChange((params) => {
      const tag = params.tag as VpnEventTag;
      if (tag === VpnEventTag.START_VPN || tag === VpnEventTag.VPN_SERVICE_STOPPED
        || tag === VpnEventTag.STOP_VPN) {
        this.refreshNetworkStatus();
      }
    });
  }

  stopNetworkStatusWatch(): void {
    if (this.statusChangeCancel != undefined) {
      this.statusChangeCancel.cancel();
      this.statusChangeCancel = undefined;
    }
  }

  async loadData(context: UIContext) {
    const msg = await bundleManager.getBundleInfoForSelf(bundleManager.BundleFlag.GET_BUNDLE_INFO_WITH_APPLICATION)
    this.appName = msg.appInfo.name
    this.appVersion = msg.versionName
  }

  /**
   * 切换开发者模式
   */
  toggleDeveloperMode(): void {
    this.developerMode = !this.developerMode;
    WGSettingsPrefs.setDeveloperMode(this.developerMode);
    LLog.info(TAG, `开发者模式: ${this.developerMode}`);
  }

  /**
   * 切换付费（定制）功能启用开关（仅debug调试设置；注册表即时生效并通知定制侧）
   */
  toggleCustomFeatures(): void {
    setCustomFeaturesEnabled(!isCustomFeaturesEnabled());
    this.customFeaturesEnabled = isCustomFeaturesEnabled();
    dispatchFeaturesEnabledChanged(this.customFeaturesEnabled);
    LLog.info(TAG, `customFeaturesEnabled: ${this.customFeaturesEnabled}`);
  }

  /**
   * 切换默认过滤模式（黑名单 ↔ 白名单）
   */
  toggleDefaultFilterMode(): void {
    this.defaultFilterMode = this.defaultFilterMode === AppFilterMode.EXCLUDED
      ? AppFilterMode.INCLUDED
      : AppFilterMode.EXCLUDED;
    WGSettingsPrefs.setDefaultFilterMode(this.defaultFilterMode);
    LLog.info(TAG, `默认过滤模式切换为: ${this.defaultFilterMode === AppFilterMode.INCLUDED ? '白名单' : '黑名单'}`);
  }

  clickToWireGuardWebSite(context: UIContext) {
    this.openUrl(context, wireguardSite);
  }

  clickToPapersWebSite(context: UIContext) {
    this.openUrl(context, wireguardPapersSite);
  }

  clickToMyGitHubWebSite(context: UIContext) {
    this.openUrl(context, myGitHubSite);
  }

  clickToOpenSourceNotice(context: UIContext) {
    this.openUrl(context, OPEN_SOURCE_NOTICE);
  }

  clickToMyGitHubProjectWebSite(context: UIContext) {
    this.openUrl(context, myGitHubProjectSite);
  }

  clickToWgVpnHome(context: UIContext) {
    this.openUrl(context, WG_VPN_HOME);
  }

  clickToUserGuide(context: UIContext) {
    this.openUrl(context, USER_GUIDE);
  }

  /**
   * 去应用市场评价（关于区常驻入口）：用户主动触发，不走系统评论弹窗
   * 与自动引导门槛/配额，直接 App Linking 跳应用市场评论页
   */
  goReview(context: UIContext): void {
    const abilityContext = context.getHostContext() as common.UIAbilityContext;
    ReviewGuide.openAppGalleryReview(abilityContext, context)
      .catch((e: BusinessError): void => {
        LLog.error(TAG, { error: e, message: '跳转应用市场评论页失败' });
      });
  }

  /**
   * 调试：直接拉起系统应用内评论弹窗（「好评弹窗测试」卡片，仅真机+华为账号），
   * 验证自动引导链路的弹窗与错误码分流
   */
  testCommentDialog(context: UIContext): void {
    const abilityContext = context.getHostContext() as common.UIAbilityContext;
    ReviewGuide.requestComment(abilityContext, context)
      .catch((e: BusinessError): void => {
        LLog.error(TAG, { error: e, message: '应用内评论请求失败' });
      });
  }

  /**
   * 调试：模拟一次VPN连接成功（不真实连接）——连接计数+1并按门槛判断，
   * 满足则当场弹轻询问（免真机连满3次即可验证全流程），未满足toast当前进度
   */
  simulateReviewConnect(context: UIContext): void {
    ReviewGuide.onVpnConnected()
      .then((shouldAsk: boolean): void => {
        if (shouldAsk) {
          openReviewAskDialog(context);
        } else {
          context.getPromptAction().showToast({
            message: `门槛未满足：连接${WGSettingsPrefs.getReviewConnectCount()}次（需${REVIEW_MIN_CONNECTS}）`
              + `/询问${WGSettingsPrefs.getReviewAskCount()}次/拒绝${WGSettingsPrefs.getReviewDeclineCount()}次`,
          });
        }
      })
      .catch((e: BusinessError): void => {
        LLog.error(TAG, { error: e, message: '模拟连接成功失败' });
      });
  }

  /**
   * 调试：重置好评引导状态（免真实连满3次验证轻询问全流程）
   */
  resetReviewGuide(context: UIContext): void {
    ReviewGuide.resetForDebug();
    context.getPromptAction().showToast({ message: '好评引导状态已重置' });
  }

  private openUrl(context: UIContext, url: string) {
    (context.getHostContext() as common.UIAbilityContext).startAbility({
      action: 'ohos.want.action.viewData',
      entities: ['entity.system.browsable'],
      uri: url
    })
      .then(() => console.info('浏览器拉起成功'))
      .catch((err: BusinessError) => {
        console.error(`失败代码: ${err.code}, 错误信息: ${err.message}`);
      });
  }

  async copyEmail(context: UIContext) {
    let pasteData = pasteboard.createData(pasteboard.MIMETYPE_TEXT_PLAIN, email);
    try {
      await systemPasteboard.setData(pasteData);
      LLog.info(TAG, "将邮箱复制进入系统剪贴板")
      context.getPromptAction().showToast({
        message: "已复制邮箱地址",
      })
    } catch (error) {
      LLog.info(TAG, `将邮箱复制进入系统剪贴板 异常！！！！：${error}`)
    }
  }

  /**
   * 刷新网络状态（设置页「修复网络」小字实时展示）
   */
  refreshNetworkStatus(): void {
    vpnKeepAliveManager.refreshNetworkDiagnosis().catch((e: BusinessError) => {
      LLog.error(TAG, e);
    });
  }

  /**
   * 修复网络（设置页按钮，冗余修复）：诊断系统网络残留 → 尽力修复（VEA销毁重试
   * + 网络刷新通知）→ 复检 → 指引（无法自动修复时建议开关WiFi/飞行模式）
   *
   * @param context UIContext（Toast用）
   */
  async repairNetwork(context: UIContext): Promise<void> {
    const toast = (m: string): void => {
      context.getPromptAction().showToast({ message: m });
    };
    toast('正在检测网络…');
    const result = await vpnKeepAliveManager.repairNetworkResidue();
    if (result === 'clean') {
      toast('未检测到网络残留，网络正常');
    } else if (result === 'repaired') {
      toast('网络已恢复');
    } else if (result === 'vpn-on') {
      toast('VPN运行中，网络经隧道转发属正常');
    } else {
      toast('无法自动修复，请开关一次WiFi或飞行模式');
    }
  }

  /**
   * @throws
   */
  async saveConfigToZip(context: UIContext) {

    // if (!canIUse('SystemCapability.FileManagement.UserFileService.FolderSelection')) {
    //   throw new WGAppException("不支持保存到本地")
    // }

    const dir = WireGuard.Paths.getZipEncodeTmpDir(context.getHostContext()!)
    const contentDir = `${dir}/compress_files` // 生成需要压缩的文件
    const zipFilePath = `${dir}/wireguard.zip` // 压缩的目标文件

    try {
      if (!await fs.access(contentDir)) {
        await fs.mkdir(contentDir, true)
      }

      const configs = WireGuard.helper.config.allDBConfig()
      const zipFilePaths: string[] = []
      const nameMap: Map<string, number> = new Map();

      for (let item of configs) {
        const content = await WireGuard.helper.dbConfig2ConfFileContent(item)
        let name = item.name ?? item.conf.inter.deviceName

        const index = nameMap.get(name) ?? 0
        nameMap.set(name, index + 1) // 出现一次加个1
        if (index != 0) {
          name = `${name}_${index + 1}`
        }

        const filePath = `${contentDir}/${name}.conf`
        let file: fs.File | undefined
        try {
          file = await fs.open(filePath, fs.OpenMode.READ_WRITE | fs.OpenMode.CREATE)
          await fs.write(file.fd, content)
          zipFilePaths.push(filePath)
          LLog.info(TAG, `创建配置:${name}`)
        } finally {
          if (file) {
            fs.close(file)
          }
        }
      }

      LLog.info(TAG, "开始压缩")
      await zlib.compressFiles(zipFilePaths, zipFilePath, {})
      LLog.info(TAG, "压缩完成，保存到本地")


      // 创建文件保存选项
      let documentSaveOptions = new picker.DocumentSaveOptions();
      // 设置为 DOWNLOAD 模式，直达下载目录
      // pickerMode设置为DOWNLOAD时，用户配置的参数newFileNames、defaultFilePathUri和fileSuffixChoices将不会生效。
      documentSaveOptions.pickerMode = picker.DocumentPickerMode.DOWNLOAD;
      let documentViewPicker = new picker.DocumentViewPicker(context.getHostContext()!);
      // 调用 save 方法，系统弹出保存界面，用户确认后返回文件 URI
      let documentSaveResult: Array<string> = await documentViewPicker.save(documentSaveOptions);
      if (documentSaveResult.length != 1) {
        LLog.info(TAG, `返回异常数量保存地址：count=${documentSaveResult.length}`)
        return
      }
      // DOWNLOAD 模式返回的是目录 URI（下载目录/包名）
      const dirUriStr = documentSaveResult[0];
      // 将目录 URI 转换为文件系统路径
      let dirPath: string = new fileUri.FileUri(dirUriStr).path;
      LLog.info(TAG, `地址: ${dirUriStr}\n转为：${dirPath}`)
      const writePath = `${dirPath}/wireguard-export.zip`;
      LLog.info(TAG, `保存: ${zipFilePath}\n到\n本地文件地址：${writePath}`)
      let wf: fs.File | undefined
      let rf: fs.File | undefined
      try {
        rf = await fs.open(zipFilePath, fs.OpenMode.READ_ONLY)
        wf = await fs.open(writePath, fs.OpenMode.READ_WRITE | fs.OpenMode.CREATE)
        await fs.copyFile(rf.fd, wf.fd)
      } finally {
        if (rf) {
          await fs.close(rf)
        }
        if (wf) {
          await fs.close(wf)
        }
      }
      LLog.info(TAG, `保存到本地成功，地址=${writePath}`)
      context.getPromptAction().showToast({
        message: "保存成功到下载目录中"
      })
    } finally {
      if (await fs.access(dir)) {
        try {
          await fs.rmdir(dir)
          LLog.info(TAG, `删除缓存目录：${dir}`)
        } catch (err) {
          LLog.error(TAG, err)
        }
      }
    }
  }
}
