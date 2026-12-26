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

import { UIExtensionContentSession } from '@kit.AbilityKit';
import { systemShare } from '@kit.ShareKit';
import { WireGuard } from 'wg_tunnel/src/main/ets/model/WGHelper';
import { LLog } from 'wg_tunnel/src/main/ets/tools/LLog';
import { WGSettingsPrefs } from 'wg_tunnel/src/main/ets/model/WGSettingsPrefs';
import { AppFilterMode, WGDBConf, AppFilterMeta, resolveAppFilterMode, QueryWhere } from 'wg_tunnel';
import { PersistenceV2, UIUtils } from '@kit.ArkUI';
import { BusinessError } from '@kit.BasicServicesKit';
import { http } from '@kit.NetworkKit';
import { ShareDebugRecordInfo } from '../ability/WGShareExtAbility';
import { MainUiConfig } from './WGMainViewModel';
import { AppStrings } from '../utils/AppStrings';

const TAG = 'ShareConfigViewModel';

/**
 * 分享配置页面 ViewModel
 *
 * 职责：
 * - 从 LocalStorage 读取 Ability 端传递的分享数据（bundleName、appName、appGalleryUrl）
 * - 根据 appGalleryUrl 决定是否从华为应用市场页面抓取应用名称
 * - 加载本地 VPN 配置列表
 * - 执行添加包名到配置的业务逻辑
 * - 管理会话生命周期（关闭分享页面）
 */
@ObservedV2
export default class ShareConfigViewModel {
  @Trace bundleName: string = '';
  @Trace appName: string = '';
  @Trace appGalleryUrl: string = '';
  @Trace hasAppGalleryUrl: boolean = false;
  @Trace configs: WGDBConf[] = [];
  @Trace selectedIndex: number = -1;
  @Trace isLoading: boolean = true;
  @Trace isAdding: boolean = false;
  @Trace messageText: string = '';
  @Trace showMessage: boolean = false;
  @Trace developerMode: boolean = WGSettingsPrefs.getDeveloperMode();
  @Trace debugShareInfos: ShareDebugRecordInfo[] = [];
  /** 添加目标列表（黑/白名单）：与配置启用状态解耦，是否启用在配置编辑页修改 */
  @Trace targetFilterMode: number = WGSettingsPrefs.getDefaultFilterMode();

  /**
   * 主页列表排序偏好（PersistenceV2 同 type 同实例）：
   * 分享列表与主页列表同序，用户在主页切换排序后分享页跟随
   */
  private uiConfig: MainUiConfig = PersistenceV2.globalConnect({
    type: MainUiConfig,
    defaultCreator: (): MainUiConfig => UIUtils.makeObserved(new MainUiConfig())
  })!;

  /** 与主页一致的排序参数 */
  private sortWhere(): QueryWhere {
    const where: QueryWhere = {
      sortAsc: this.uiConfig.listSortAsc,
      sortColumn: this.uiConfig.sortColumn,
    };
    return where;
  }

  private storage: LocalStorage | undefined = undefined;
  private session: UIExtensionContentSession | undefined = undefined;

  /**
   * 预览模式（调试设置「分享界面测试」入口）：假数据渲染仅供调整UI，
   * confirmAdd 不执行真实添加（防止假配置按 index 覆盖真实库配置）
   */
  previewMode: boolean = false;

  /**
   * 预览模式关闭回调（半模态 sheet 宿主注入）：取消/关闭时收起 sheet。
   * 真实分享流程走 session 终止，不使用此回调
   */
  previewDismiss: (() => void) | undefined = undefined;

  /**
   * 异步初始化（@Entry 页面入口调用，传入 SharedLocalStorage）
   * 先渲染界面（isLoading=true），再异步绑定 Storage + 加载配置
   */
  async initAsync(storage: LocalStorage | undefined): Promise<void> {
    if (storage) {
      this.bindStorage(storage);
      this.waitForAsyncData();
    }
    try {
      this.loadConfigs();
    } catch (_e) {
      // 数据库未初始化
      this.isLoading = false;
    }
  }

  /**
   * 异步初始化（Preview 用，注入假数据）
   */
  async initAsyncWithMock(
    bundleName: string, appName: string, appGalleryUrl: string,
    hasAppGalleryUrl: boolean, configs: WGDBConf[],
    debugInfos: ShareDebugRecordInfo[],
  ): Promise<void> {
    this.bundleName = bundleName;
    this.appName = appName;
    this.appGalleryUrl = appGalleryUrl;
    this.hasAppGalleryUrl = hasAppGalleryUrl;
    this.configs = configs;
    this.debugShareInfos = debugInfos;
    if (configs.length === 1) {
      this.onConfigSelected(0);
    }
    // developerMode 不再强制开启：DEBUG 区随应用内「开发者模式」开关显隐
    this.isLoading = false;
    this.previewMode = true;
  }

  /**
   * 绑定 LocalStorage 和 session（在 View aboutToAppear 中调用）
   */
  bindStorage(storage: LocalStorage): void {
    this.storage = storage;
    this.session = storage.get<UIExtensionContentSession>('session');
  }

  /**
   * 加载本地 VPN 配置列表（与主页列表同序：复用主页排序偏好）
   */
  loadConfigs(): void {
    try {
      this.configs = WireGuard.helper.config.allDBConfig(this.sortWhere());
      LLog.info(TAG, `Loaded ${this.configs.length} configs`);
      if (this.configs.length === 1) {
        this.onConfigSelected(0);
      }
    } catch (e) {
      LLog.error(TAG, { error: e, message: 'Failed to load configs' });
      this.configs = [];
    }
    this.isLoading = false;
  }

  /**
   * 异步等待 Ability 端从分享内容解析的数据
   * 根据 appGalleryUrl 决定是否触发 AppGallery 名称抓取
   */
  waitForAsyncData(): void {
    let attempts = 0;
    const maxAttempts = 30; // 30 × 100ms = 3s
    let bundleNameReady = false;
    let debugReady = !this.developerMode; // 非开发者模式不等 debug 数据
    let nameFetched = false;

    const timer = setInterval(() => {
      attempts++;
      if (!this.storage) {
        clearInterval(timer);
        return;
      }

      if (!bundleNameReady) {
        const name = this.storage.get<string>('bundleName');
        if (name !== undefined && name !== null) {
          bundleNameReady = true;
          if (name.length > 0) {
            this.bundleName = name;
            LLog.info(TAG, `Async: resolved bundleName: ${name}`);
          }
          // bundleName 就绪后立即尝试读取其他字段
          const app = this.storage.get<string>('appName');
          if (app && app.length > 0) {
            this.appName = app;
          }
          const galleryUrl = this.storage.get<string>('appGalleryUrl');
          if (galleryUrl && galleryUrl.length > 0) {
            this.appGalleryUrl = galleryUrl;
          }
          const hasUrl = this.storage.get<boolean>('shouldFetchIcon');
          if (hasUrl !== undefined && hasUrl !== null) {
            this.hasAppGalleryUrl = hasUrl;
          }
        }
      } else {
        // bundleName 已就绪，继续等 appName
        const app = this.storage.get<string>('appName');
        if (app && app.length > 0 && this.appName.length === 0) {
          this.appName = app;
        }
        const galleryUrl = this.storage.get<string>('appGalleryUrl');
        if (galleryUrl && galleryUrl.length > 0 && this.appGalleryUrl.length === 0) {
          this.appGalleryUrl = galleryUrl;
        }

        // 根据 hasAppGalleryUrl 决定是否抓取应用名
        if (!nameFetched && this.bundleName.length > 0 && this.hasAppGalleryUrl &&
          this.appName.length === 0) {
          nameFetched = true;
          this.fetchAppGalleryInfo();
        }
      }

      if (!debugReady) {
        const jsonStr = this.storage.get<string>('shareDebugInfos');
        if (jsonStr !== undefined && jsonStr !== null) {
          debugReady = true;
          if (jsonStr.length > 0) {
            try {
              this.debugShareInfos = JSON.parse(jsonStr) as ShareDebugRecordInfo[];
              LLog.info(TAG, `Debug: loaded ${this.debugShareInfos.length} share record(s)`);
            } catch (e) {
              LLog.warn(TAG, { error: e, message: 'Debug: failed to parse shareDebugInfos' });
            }
          }
        }
      }

      if ((bundleNameReady && debugReady) || attempts >= maxAttempts) {
        clearInterval(timer);
        // 超时后如果还需要抓取名称，尝试一次
        if (!nameFetched && this.bundleName.length > 0 && this.hasAppGalleryUrl &&
          this.appName.length === 0) {
          this.fetchAppGalleryInfo();
        }
        if (this.bundleName.length > 0 && !this.hasAppGalleryUrl) {
          LLog.info(TAG, 'hasAppGalleryUrl=false, skipping AppGallery name fetch (APK share)');
        }
      }
    }, 100);
  }

  /**
   * 从华为应用市场页面抓取应用名称
   * 解析 HTML title 标签获取应用名
   */
  private fetchAppGalleryInfo(): void {
    if (this.bundleName.length === 0) {
      return;
    }

    const fetchUrl = this.appGalleryUrl.length > 0
      ? this.appGalleryUrl
      : `https://appgallery.huawei.com/app/detail?id=${this.bundleName}`;
    LLog.info(TAG, `fetchAppGalleryInfo: ${fetchUrl}`);

    // 将 store:// 协议转为 https://
    const httpsUrl = fetchUrl.replace(/^store:\/\//, 'https://');

    try {
      const httpRequest = http.createHttp();
      httpRequest.request(httpsUrl, {
        method: http.RequestMethod.GET,
        header: {
          'Accept': 'text/html',
          'User-Agent': 'Mozilla/5.0 (Linux; HarmonyOS) AppleWebKit/537.36',
        },
        connectTimeout: 10000,
        readTimeout: 10000,
      }).then((response) => {
        httpRequest.destroy();
        if (response.responseCode !== 200) {
          LLog.warn(TAG, `fetchAppGalleryInfo: HTTP ${response.responseCode}`);
          return;
        }
        const html = response.result as string;
        if (!html || html.length === 0) {
          LLog.warn(TAG, 'fetchAppGalleryInfo: empty HTML response');
          return;
        }
        // 解析 title 标签获取应用名称
        const appName = this.parseAppNameFromHtml(html);
        if (appName && appName.length > 0 && this.appName.length === 0) {
          this.appName = appName;
          LLog.info(TAG, `fetchAppGalleryInfo: got appName=${appName}`);
        }
      }).catch((e: BusinessError) => {
        LLog.warn(TAG, { error: e, message: 'fetchAppGalleryInfo HTTP request failed' });
      });
    } catch (e) {
      LLog.warn(TAG, { error: e, message: 'fetchAppGalleryInfo failed' });
    }
  }

  /**
   * 从 HTML 的 title 标签解析应用名称
   * 华为应用市场页面 title 格式通常为: "应用名-华为应用市场" 或 "应用名 - AppGallery"
   */
  private parseAppNameFromHtml(html: string): string | undefined {
    const titlePattern = new RegExp('<title[^>]*>([^<]+)</title>', 'i');
    const match = titlePattern.exec(html);
    if (match !== null && match.length > 1 && match[1].length > 0) {
      let title = match[1].trim();
      title = title.replace(/\s*[-|]\s*(华为应用市场|AppGallery|HUAWEI AppGallery).*/i, '').trim();
      if (title.length > 0) {
        return title;
      }
    }
    return undefined;
  }

  /**
   * 获取配置的过滤生效模式（优先显式 appFilterMode，旧配置按数组推断）
   */
  getFilterMode(config: WGDBConf): AppFilterMode {
    const inter = config.conf.inter;
    return resolveAppFilterMode(inter.appFilterMode, inter.excludedApplications, inter.includedApplications);
  }

  /**
   * 检查包名是否已在指定目标列表中（黑/白名单独立保留，仅在另一列表中不算重复）
   */
  isDuplicate(config: WGDBConf, name: string, target: AppFilterMode): boolean {
    if (target === AppFilterMode.INCLUDED) {
      const included = config.conf.inter.includedApplications;
      return included !== undefined && included.includes(name);
    }
    const excluded = config.conf.inter.excludedApplications;
    return excluded !== undefined && excluded.includes(name);
  }

  /**
   * 获取添加目标列表描述文字
   */
  getTargetFilterModeText(): string {
    return this.targetFilterMode === AppFilterMode.INCLUDED
      ? AppStrings.s('share_filter_white_name') : AppStrings.s('share_filter_black_name');
  }

  onConfigSelected(index: number): void {
    this.selectedIndex = index;
    if (index >= 0 && index < this.configs.length) {
      // 目标列表默认跟随配置生效模式；未启用时用设置页默认模式
      const mode = this.getFilterMode(this.configs[index]);
      this.targetFilterMode = (mode !== AppFilterMode.NONE)
        ? mode : WGSettingsPrefs.getDefaultFilterMode();
    }
  }

  /**
   * 确认添加包名到选中的配置
   * 目标列表由 targetFilterMode 决定（黑/白名单自选，默认跟随配置生效模式）；
   * 不改动配置的启用状态（appFilterMode），是否启用去配置编辑页修改
   */
  confirmAdd(): void {
    if (this.previewMode) {
      // 预览模式仅用于调整UI，配置列表为假数据，禁止按 index 写真实库
      this.showPromptMessage(AppStrings.s('share_preview_only'));
      return;
    }
    if (this.selectedIndex < 0 || this.selectedIndex >= this.configs.length) {
      this.showPromptMessage(AppStrings.s('share_pick_config'));
      return;
    }
    if (!this.bundleName || this.bundleName.length === 0) {
      this.showPromptMessage(AppStrings.s('share_no_bundle_short'));
      return;
    }

    const config = this.configs[this.selectedIndex];
    const bundleName = this.bundleName;
    const target = this.targetFilterMode === AppFilterMode.INCLUDED
      ? AppFilterMode.INCLUDED : AppFilterMode.EXCLUDED;
    const targetText = target === AppFilterMode.INCLUDED
      ? AppStrings.s('share_filter_white_name') : AppStrings.s('share_filter_black_name');

    if (this.isDuplicate(config, bundleName, target)) {
      this.showPromptMessage(AppStrings.f('share_dup', bundleName, config.name, targetText));
      return;
    }

    this.isAdding = true;
    try {
      const inter = config.conf.inter;
      // 旧配置无显式模式：按既有数组物化生效模式（保持旧语义，消除双数组共存的互斥歧义）
      if (inter.appFilterMode === undefined) {
        inter.appFilterMode = resolveAppFilterMode(
          undefined, inter.excludedApplications, inter.includedApplications);
      }
      // 追加进目标列表，另一列表原样保留
      const targetList = target === AppFilterMode.INCLUDED
        ? (inter.includedApplications ?? []) : (inter.excludedApplications ?? []);
      targetList.push(bundleName);
      if (target === AppFilterMode.INCLUDED) {
        inter.includedApplications = targetList;
      } else {
        inter.excludedApplications = targetList;
      }
      // 合并元数据（不覆盖另一列表已有 meta）
      const existingMeta = inter.appFilterMeta ?? {};
      existingMeta[bundleName] = {
        appName: this.appName.length > 0 ? this.appName : undefined,
        isShared: true,
      };
      inter.appFilterMeta = existingMeta;

      // 反查 table id：与展示列表同查询同序（同排序参数 + 同样过滤空行），修按 index 反查的错位隐患
      const rows = WireGuard.helper.config.allConfig(this.sortWhere())
        .filter((it) => it.config && it.config.length > 0);
      if (rows.length > this.selectedIndex) {
        const tableId = rows[this.selectedIndex].id;
        if (tableId !== undefined) {
          WireGuard.helper.config.updateConfig(tableId, config);
          LLog.info(TAG, `Config "${config.name}" updated in database (target=${targetText})`);
        }
      }

      const displayName = this.appName.length > 0 ? `${this.appName} (${bundleName})` : bundleName;
      const enabledHint = this.getFilterMode(config) === AppFilterMode.NONE
        ? AppStrings.s('share_added_filter_off') : '';
      this.showPromptMessage(AppStrings.f('share_added', displayName, config.name, targetText, enabledHint));

      setTimeout(() => {
        this.closeSession();
      }, 1500);
    } catch (e) {
      LLog.error(TAG, { error: e, message: 'Failed to add bundleName to config' });
      this.showPromptMessage(AppStrings.s('share_add_failed'));
    } finally {
      this.isAdding = false;
    }
  }

  /**
   * 关闭分享会话
   */
  closeSession(): void {
    if (!this.session && this.previewDismiss) {
      // 预览模式（半模态 sheet）：无分享会话，由宿主回调收起 sheet
      this.previewDismiss();
      return;
    }
    if (this.session) {
      try {
        const resultCode = systemShare.ShareAbilityResultCode.CLOSE;
        this.session.terminateSelfWithResult({ resultCode: resultCode });
      } catch (e) {
        LLog.error(TAG, { error: e, message: 'Failed to terminate session' });
        try {
          this.session.terminateSelf();
        } catch (e2) {
          LLog.error(TAG, { error: e2, message: 'Failed to terminateSelf fallback' });
        }
      }
    }
  }

  /**
   * 显示提示消息（3秒后自动消失）
   */
  showPromptMessage(msg: string): void {
    this.messageText = msg;
    this.showMessage = true;
    setTimeout(() => {
      this.showMessage = false;
    }, 3000);
  }

  /**
   * 取消操作，关闭会话
   */
  cancel(): void {
    this.closeSession();
  }
}
