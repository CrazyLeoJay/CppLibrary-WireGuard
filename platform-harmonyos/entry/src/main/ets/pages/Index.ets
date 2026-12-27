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
import { WGMainViewNavDest } from 'wg_ui';

@Entry
@Component
struct Index {
  nav: NavPathStack = new NavPathStack();

  build() {
    Navigation(this.nav) {
      WGMainViewNavDest({ nav: this.nav })
        .width('100%')
        .height('100%')
    }
    .hideTitleBar(true)
    // 显式单栏：默认 Auto 在 >600vp（平板/PC/自由窗）会自动切 Split，
    // 把主页压进 240vp 左栏（首页分屏后文本压缩、标题栏按钮被挤的根因）。
    // 主页全宽交给 WGTitleBar 按窗口断点做自适应。
    .mode(NavigationMode.Stack)
  }
}

