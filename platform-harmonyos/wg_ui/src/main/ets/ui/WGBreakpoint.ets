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

/**
 * 窗口断点基础设施（一多适配的宽度判定来源）
 *
 * 方案：系统断点 WidthBreakpoint（xs/sm/md/lg/xl 五档，阈值与系统一致，
 * 无需自定义常量）。官方一多要求"项目未建立断点体系时必须优先用系统断点"。
 *
 * 读写链路：
 * - 写入侧：EntryAbility 在 windowStage.loadContent 的回调内调用
 *   attachWGBreakpointListener（getMainWindowSync 必须在回调内，提前拿到的
 *   是 0×0 窗口，断点初值与监听注册都会出错）；监听 windowSizeChange，
 *   把 uiContext.getWindowWidthBreakpoint() 写入 AppStorageV2 单例。
 *   windowSizeChange 覆盖：自由窗口拖拽（平板/PC）、旋转、折叠展开、分屏。
 * - 消费侧：@ComponentV2 组件用 wgBreakpointState() 取同一单例，build 里
 *   直接读 @Trace 字段（断点变化自动触发重建）。禁止用 get 计算属性从
 *   断点派生 UI 状态（getter 不被框架追踪）。
 *
 * 窗口尺寸监听要点（官方）：
 * - 回调里只更新 UI 状态，不做复杂计算；初始值与监听缺一不可。
 * - 防泄漏：监听挂在主窗口生命周期上，Ability 销毁时随窗口回收
 *   （主窗口与 Ability 同生命周期，无需组件侧 off）。
 */
import { AppStorageV2, UIUtils, window } from '@kit.ArkUI';
import { LLog } from 'wg_tunnel/src/main/ets/tools/LLog';

const TAG = "WG断点";

/** 窗口横向断点全局状态（AppStorageV2 内存级单例，模式先例 wg_tunnel/LongTaskModel） */
@ObservedV2
export class WGBreakpointState {
  /** 当前窗口横向断点（系统枚举：WIDTH_XS/SM/MD/LG/XL），随窗口变化自动更新 */
  @Trace widthBp: WidthBreakpoint = WidthBreakpoint.WIDTH_SM;
  /** 当前窗口宽度（vp），windowSizeChange 实时更新；0 表示尚未挂接/获取失败 */
  @Trace widthVp: number = 0;
}

/** 取全局断点状态单例（写入侧与消费侧必须共用同一个 connect 连接） */
export function wgBreakpointState(): WGBreakpointState {
  return AppStorageV2.connect(WGBreakpointState, () => UIUtils.makeObserved(new WGBreakpointState()))!;
}

let bpListenerAttached: boolean = false;

/**
 * 挂接主窗口断点监听（幂等，重复调用只挂一次）
 *
 * 必须在 windowStage.loadContent 的回调内调用（此时窗口已完成布局）。
 */
export function attachWGBreakpointListener(mainWindow: window.Window): void {
  if (bpListenerAttached) {
    return;
  }
  try {
    const state: WGBreakpointState = wgBreakpointState();
    const ui: UIContext = mainWindow.getUIContext();
    // 初始值：与监听缺一不可，只有监听没有初值会首次渲染用错默认值
    state.widthBp = ui.getWindowWidthBreakpoint();
    state.widthVp = ui.px2vp(mainWindow.getWindowProperties().windowRect.width);
    mainWindow.on('windowSizeChange', (size: window.Size) => {
      // 回调只更新 UI 状态：宽度实时换算 + 断点由系统按窗口宽度判定
      state.widthVp = ui.px2vp(size.width);
      state.widthBp = ui.getWindowWidthBreakpoint();
    });
    bpListenerAttached = true;
    LLog.info(TAG, `断点监听已挂接，初始断点=${state.widthBp}，宽度=${state.widthVp}vp`);
  } catch (e) {
    // 失败不阻断启动流程：组件回落 WIDTH_SM 默认值（手机形态），下次启动重试
    LLog.error(TAG, `断点监听挂接失败: ${(e as BusinessError).message}`);
  }
}
