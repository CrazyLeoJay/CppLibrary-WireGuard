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
import { abilityAccessCtrl, Permissions } from '@kit.AbilityKit';
import { LLog } from 'wg_tunnel/src/main/ets/tools/LLog';

const TAG = '剪贴板权限';

/**
 * 请求剪贴板读取权限（ohos.permission.READ_PASTEBOARD，user_grant）
 *
 * 已授权直接返回 true；未授权弹一次系统授权弹窗。
 * 未申请权限直接读 pasteboard 会因权限错误失败——主页"从剪贴板读取"与
 * 编辑页应用过滤剪贴板共用此处，勿在读前跳过权限申请。
 *
 * @returns true 已授权；false 拒绝/申请异常
 */
export async function requestClipboardReadPermission(context: Context): Promise<boolean> {
  const atManager = abilityAccessCtrl.createAtManager();
  try {
    const grantStatus = await atManager.checkAccessToken(
      context.applicationInfo.accessTokenId,
      'ohos.permission.READ_PASTEBOARD' as Permissions
    );
    if (grantStatus === abilityAccessCtrl.GrantStatus.PERMISSION_GRANTED) {
      return true;
    }
  } catch (e) {
    LLog.warn(TAG, `checkAccessToken error: ${JSON.stringify(e)}`);
  }
  // 权限未授予，发起运行时请求
  try {
    const result = await atManager.requestPermissionsFromUser(context, ['ohos.permission.READ_PASTEBOARD'] as Permissions[]);
    if (result.authResults.length > 0 && result.authResults[0] === 0) {
      LLog.info(TAG, 'requestClipboardReadPermission: granted');
      return true;
    }
    LLog.warn(TAG, 'requestClipboardReadPermission: denied');
    return false;
  } catch (e) {
    LLog.warn(TAG, `requestPermissionsFromUser error: ${JSON.stringify(e)}`);
    return false;
  }
}
