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
import { bundleManager, common } from '@kit.AbilityKit';
import { commentManager } from '@kit.AppGalleryKit';
import { BusinessError } from '@kit.BasicServicesKit';
import { UIContext } from '@ohos.arkui.UIContext';
import { LLog, WGSettingsPrefs } from 'wg_tunnel';
import { shouldAskReview } from './ReviewAskPolicy';

const TAG = '好评引导';

/**
 * 好评引导管理器（单例）
 *
 * 基于 AppGallery Kit 应用评论服务（commentManager.showCommentDialog，6.0.0(20)+）
 * 拉起系统应用内评论弹窗；系统侧自动控频（每版本一次、距上次评分满一年、
 * 每版本弹窗有次数上限）。本管理器在其上加应用侧策略（见 ReviewAskPolicy）：
 * 连接成功价值时刻先弹轻询问，用户确认后才真正拉系统弹窗，避免无谓消耗系统配额。
 *
 * 错误码（1021500001~1021500009）语义与处置：
 * - 0007/0008/0009 本版本已评论/弹窗达上限/一年内已评 → 标记完成（本轮不再自动引导），
 *   并降级直达应用市场评论页（用户已在轻询问中确认评价意图，不静默吞掉）；
 * - 0006 未登录华为账号 → 提示登录，不改完成标记；
 * - 0003 未安装应用市场客户端 → 日志静默（降级跳转同样依赖应用市场）；
 * - 其余（内部错误/服务异常/参数/上下文无效）→ 降级 App Linking 跳应用市场评论页。
 *
 * 手动入口（设置页「去应用市场评价」）为用户主动触发，不走上述弹窗链路
 * （系统配额/登录态约束会把主动行为静默吞掉），直接跳应用市场评论页（openAppGalleryReview）。
 */
class ReviewGuideManagerImpl {
  private appVersionName: string = '';
  private appBundleName: string = '';

  /**
   * VPN 连接成功沿：计数+1 并持久化，返回是否应该弹出轻询问
   */
  async onVpnConnected(): Promise<boolean> {
    await this.ensureBundleInfo();
    this.resetQuotaIfVersionChanged();
    const connectCount = WGSettingsPrefs.getReviewConnectCount() + 1;
    WGSettingsPrefs.setReviewConnectCount(connectCount);
    const shouldAsk = shouldAskReview(Date.now(), connectCount, WGSettingsPrefs.getReviewLastAskTime(),
      WGSettingsPrefs.getReviewAskCount(), WGSettingsPrefs.getReviewDeclineCount(), WGSettingsPrefs.getReviewDone());
    if (shouldAsk) {
      LLog.info(TAG, `连接成功第${connectCount}次，满足好评询问门槛`);
    }
    return shouldAsk;
  }

  /**
   * 轻询问已弹出：占用一次询问配额并记录时刻
   */
  markAsked(): void {
    WGSettingsPrefs.setReviewAskCount(WGSettingsPrefs.getReviewAskCount() + 1);
    WGSettingsPrefs.setReviewLastAskTime(Date.now());
  }

  /**
   * 用户点「暂不」：拒绝计数（达到 REVIEW_MAX_DECLINES 后永不再问）
   */
  markDeclined(): void {
    WGSettingsPrefs.setReviewDeclineCount(WGSettingsPrefs.getReviewDeclineCount() + 1);
    LLog.info(TAG, `用户暂不评价（第${WGSettingsPrefs.getReviewDeclineCount()}次拒绝）`);
  }

  /**
   * 拉起应用内评论（系统弹窗），失败按错误码分流，可降级跳应用市场评论页
   *
   * @param context UIAbilityContext（showCommentDialog 要求）
   * @param uiContext 用于 toast 提示
   */
  async requestComment(context: common.UIAbilityContext, uiContext: UIContext): Promise<void> {
    LLog.info(TAG, '拉起应用内评论弹窗');
    try {
      await commentManager.showCommentDialog(context);
      LLog.info(TAG, '应用内评论弹窗交互完成');
      this.markDone();
    } catch (e) {
      const err = e as BusinessError;
      switch (err.code) {
        case 1021500007:
        case 1021500008:
        case 1021500009:
          // 本版本已评论/弹窗次数达上限/一年内已评：系统配额已尽，本轮不再自动引导；
          // 但用户刚确认了评价意图——降级直达应用市场评论页继续服务该意图
          // （与设置页手动入口同一原则：主动意图不静默吞掉）
          LLog.info(TAG, `评论配额已尽（code=${err.code}），标记完成并跳转应用市场评论页`);
          this.markDone();
          await this.openAppGalleryReview(context, uiContext);
          break;
        case 1021500006:
          LLog.info(TAG, '用户未登录华为账号，提示登录');
          uiContext.getPromptAction().showToast({ message: '请先在应用市场登录华为账号' });
          break;
        case 1021500003:
          LLog.warn(TAG, `未安装应用市场客户端: ${err.message}`);
          break;
        default:
          LLog.warn(TAG, { error: err, message: `showCommentDialog failed: ${err.code}` });
          await this.fallbackToAppGallery(context);
          break;
      }
    }
  }

  /**
   * 调试：重置全部引导状态（真机验证轻询问全流程时用，免真实连满3次）
   */
  resetForDebug(): void {
    WGSettingsPrefs.setReviewConnectCount(0);
    WGSettingsPrefs.setReviewLastAskTime(0);
    WGSettingsPrefs.setReviewAskCount(0);
    WGSettingsPrefs.setReviewDeclineCount(0);
    WGSettingsPrefs.setReviewDone(false);
    WGSettingsPrefs.setReviewDoneVersion('');
    LLog.info(TAG, '好评引导状态已重置');
  }

  /** 标记本轮引导完成（已评价或系统配额已尽），记录版本供升级后重置 */
  private markDone(): void {
    WGSettingsPrefs.setReviewDone(true);
    WGSettingsPrefs.setReviewDoneVersion(this.appVersionName);
  }

  /**
   * 手动入口直达应用市场评论页（设置页「去应用市场评价」）：
   * 用户主动触发，不拉系统评论弹窗（其配额/登录态约束会把主动行为静默吞掉），
   * 也不占自动引导配额，直接 App Linking 跳评论区，失败 toast 提示
   */
  async openAppGalleryReview(context: common.UIAbilityContext, uiContext: UIContext): Promise<void> {
    await this.ensureBundleInfo();
    if (this.appBundleName === '') {
      uiContext.getPromptAction().showToast({ message: '获取应用信息失败，请稍后重试' });
      return;
    }
    try {
      await context.openLink(this.buildReviewLink(), { appLinkingOnly: false });
      LLog.info(TAG, '已跳转应用市场评论页（手动入口）');
    } catch (e) {
      LLog.warn(TAG, { error: e as BusinessError, message: '跳转应用市场评论页失败' });
      uiContext.getPromptAction().showToast({ message: '跳转应用市场失败，请确认已安装应用市场' });
    }
  }

  /** 应用市场评论页 App Linking（id=包名，action=write-review 直达评论区） */
  private buildReviewLink(): string {
    return `https://appgallery.huawei.com/app/detail?id=${this.appBundleName}&action=write-review`;
  }

  /**
   * 应用内评论弹窗失败后的降级：App Linking 跳应用市场评论页
   */
  private async fallbackToAppGallery(context: common.UIAbilityContext): Promise<void> {
    try {
      await context.openLink(this.buildReviewLink(), { appLinkingOnly: false });
      LLog.info(TAG, '已降级跳转应用市场评论页');
    } catch (e) {
      LLog.warn(TAG, { error: e as BusinessError, message: '跳转应用市场评论页失败' });
    }
  }

  /**
   * 版本升级后重置本轮配额：系统侧每版本重新允许评论一次，
   * 本地 done/询问/拒绝计数同步重置（连接计数终身累计不重置）
   */
  private resetQuotaIfVersionChanged(): void {
    if (this.appVersionName === '') {
      return;
    }
    const doneVersion = WGSettingsPrefs.getReviewDoneVersion();
    if (doneVersion !== '' && doneVersion !== this.appVersionName) {
      WGSettingsPrefs.setReviewDone(false);
      WGSettingsPrefs.setReviewDoneVersion('');
      WGSettingsPrefs.setReviewAskCount(0);
      WGSettingsPrefs.setReviewDeclineCount(0);
      LLog.info(TAG, `应用已升级（${doneVersion} → ${this.appVersionName}），好评引导配额重置`);
    }
  }

  /** 缓存当前版本号与包名（评论降级链接与版本重置锚点） */
  private async ensureBundleInfo(): Promise<void> {
    if (this.appVersionName !== '') {
      return;
    }
    try {
      const info =
        await bundleManager.getBundleInfoForSelf(bundleManager.BundleFlag.GET_BUNDLE_INFO_DEFAULT);
      this.appVersionName = info.versionName;
      this.appBundleName = info.name;
    } catch (e) {
      // 版本信息获取失败：跳过版本重置判断（done标记继续有效），降级链接退化为不跳转
      LLog.warn(TAG, { error: e as BusinessError, message: '获取应用版本信息失败' });
    }
  }
}

export const ReviewGuide = new ReviewGuideManagerImpl();
