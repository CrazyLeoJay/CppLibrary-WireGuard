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
 * 「解析测试」的结果展示：三行纵向排列（本地、权威、采用）
 *
 * 每行是「行名标签 + 目标 DNS 标签 + 结果」：行名说明这是哪一路，目标 DNS 标签说明这一路的答案
 * 是哪个 DNS 服务给的，一眼能看出本地解析用的是哪台、权威是哪一台应答的、最终采用了谁。
 * 编辑页与预览页共用。
 */
import { DnsTestRow } from 'wg_tunnel';

@ComponentV2
export struct DnsTestResultView {
  @Param @Require rows: DnsTestRow[]

  build() {
    Column({ space: '8vp' }) {
      ForEach(this.rows, (row: DnsTestRow) => {
        this.buildRow(row)
      }, (row: DnsTestRow) => row.label)
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  buildRow(row: DnsTestRow) {
    Column({ space: '2vp' }) {
      Row({ space: '8vp' }) {
        // 行名：本地 / 权威 / 采用
        Text(row.label)
          .fontSize('12fp')
          .fontColor(Color.White)
          .backgroundColor($r('app.color.wg_new_card_item_select_color'))
          .borderRadius('6vp')
          .padding({ left: '8vp', right: '8vp', top: '3vp', bottom: '3vp' })
        // 目标 DNS：这一路的答案是哪个 DNS 服务给的（没有可标的就不占位）
        if (row.server.length > 0) {
          Text(row.server)
            .fontSize('12fp')
            .fontColor($r('sys.color.font_secondary'))
            .border({ width: '1vp', color: $r('app.color.wg_input_border'), radius: 6 })
            .borderRadius('6vp')
            .padding({ left: '8vp', right: '8vp', top: '3vp', bottom: '3vp' })
            .maxLines(1)
            .textOverflow({ overflow: TextOverflow.Ellipsis })
            .constraintSize({ maxWidth: '60%' })
        }
        // 结果
        Text(row.failed && row.result.length === 0 ? '解析失败' : row.result)
          .fontSize('14fp')
          .fontColor(row.failed ? $r('app.color.wg_status_error') : $r('app.color.wg_status_ok'))
          .layoutWeight(1)
      }
      .width('100%')
      .alignItems(VerticalAlign.Top)

      if (row.note.length > 0) {
        Text(row.note)
          .fontSize('12fp')
          .fontColor($r('sys.color.font_secondary'))
          .width('100%')
      }
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
  }
}
