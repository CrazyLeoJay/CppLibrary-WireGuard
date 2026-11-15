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
import { LLog } from 'wg_tunnel';

const TAG = '好评引导';

/**
 * 好评引导管理器（单例）
 *
 * 直接基于 AppGallery Kit 应用评论服务（commentManager.showCommentDialog，6.0.0(20)+）
 * 拉起系统应用内评论弹窗，频控完全交给系统官方策略：每版本一次、距上次评分满一年、
 * 每版本弹窗次数上限——配额尽自动拒绝（错误码1021500007/0008/0009），应用侧不再
 * 自建轻询问弹窗与本地门槛计数。
 *
 * 触发时机：VPN连接成功沿延迟3秒（WGMainView），仅主页前台。
 * 入口语义：
 * - 自动引导/调试「好评弹窗测试」→ requestComment：系统弹窗，配额尽静默（官方策略）；
 * - 设置页「去应用市场评价」→ openAppGalleryReview：用户主动触发，直达应用市场评论页。
 */
class ReviewGuideManagerImpl {
  private appBundleName: string = '';

  /**
   * 拉起系统应用内评论弹窗（频控由系统官方策略决定）
   *
   * 错误码处置（自动引导场景全部静默，仅日志）：
   * - 0007/0008/0009 本版本已评论/弹窗达上限/一年内已评：系统配额已尽，正常态；
   * - 0006 未登录华为账号 / 0003 未安装应用市场客户端：系统侧无法弹出；
   * - 其余（内部错误/服务异常/参数/上下文无效）：日志记录。
   *
   * @param context UIAbilityContext（showCommentDialog 要求）
   * @param uiContext 预留（官方策略下无需用户提示）
   */
  async requestComment(context: common.UIAbilityContext, uiContext?: UIContext): Promise<void> {
    LLog.info(TAG, '拉起系统应用内评论弹窗（频控交给官方策略）');
    try {
      await commentManager.showCommentDialog(context);
      LLog.info(TAG, '应用内评论弹窗交互完成');
    } catch (e) {
      const err = e as BusinessError;
      switch (err.code) {
        case 1021500007:
        case 1021500008:
        case 1021500009:
          LLog.info(TAG, `评论配额已尽（code=${err.code}），系统官方策略拦截，静默`);
          break;
        case 1021500006:
          LLog.info(TAG, '用户未登录华为账号，系统无法弹出');
          break;
        case 1021500003:
          LLog.warn(TAG, `未安装应用市场客户端: ${err.message}`);
          break;
        default:
          LLog.warn(TAG, { error: err, message: `showCommentDialog failed: ${err.code}` });
          break;
      }
    }
  }

  /**
   * 设置页「去应用市场评价」手动入口：用户主动触发，不经系统弹窗
   * （其配额/登录态约束会把主动行为静默吞掉），直接 App Linking 跳评论区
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

  /** 缓存当前包名（评论页链接用） */
  private async ensureBundleInfo(): Promise<void> {
    if (this.appBundleName !== '') {
      return;
    }
    try {
      const info =
        await bundleManager.getBundleInfoForSelf(bundleManager.BundleFlag.GET_BUNDLE_INFO_DEFAULT);
      this.appBundleName = info.name;
    } catch (e) {
      LLog.warn(TAG, { error: e as BusinessError, message: '获取应用信息失败' });
    }
  }
}

export const ReviewGuide = new ReviewGuideManagerImpl();
