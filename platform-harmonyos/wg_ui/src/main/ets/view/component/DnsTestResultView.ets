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
 * 「解析测试」的结果展示：一张三行的表格（本地、权威、采用）
 *
 *      来源 │ 目标 DNS              │ 解析结果
 *     ──────┼───────────────────────┼──────────────────
 *     本地   │ 系统 DNS 10.3.3.2     │ 10.3.3.6
 *     权威   │ 209.249.51.187        │ 115.197.88.103
 *     采用   │ 权威(209.249.51.187)  │ 115.197.88.103
 *
 * - 表头固定在最上面。
 * - 「来源」列固定在左侧；右边两列放在可左右滑动的区域里，屏幕窄时滑动查看，行名始终可见。
 * - 「目标 DNS」说明这一路的答案是哪个 DNS 服务给的，编辑页与预览页共用。
 *
 * 表格尽量紧凑：行高不是写死的，而是先量出这一行文字实际要占多高，单行的行就只有一行高，
 * 文字折行的行才相应变高。左右两边用的是同一份行高，所以始终对齐。
 */
import { MeasureOptions } from '@ohos.measure';
import { DnsTestRow } from 'wg_tunnel';

/** 「来源」固定列的宽度（vp） */
const COL_SOURCE_WIDTH: number = 56;

/** 「目标 DNS」列的宽度（vp） */
const COL_SERVER_WIDTH: number = 240;

/** 「解析结果」列的宽度（vp） */
const COL_RESULT_WIDTH: number = 200;

/** 表头高度（vp） */
const HEADER_HEIGHT: number = 28;

/** 数据行的最小高度（vp），单行文字的行就是这个高度 */
const MIN_ROW_HEIGHT: number = 28;

/** 单元格左右内边距（vp） */
const CELL_PADDING_H: number = 6;

/** 单元格上下内边距（vp） */
const CELL_PADDING_V: number = 4;

/** 数据单元格字号（fp） */
const BODY_FONT_SIZE: number = 12;

/** 数据单元格最多显示几行，超出以省略号结尾 */
const BODY_MAX_LINES: number = 3;

@ComponentV2
export struct DnsTestResultView {
  @Param @Require rows: DnsTestRow[]

  /**
   * 量一段文字在本表格的单元格宽度内要占多高（vp）
   * @returns 文字高度；内容为空或量不出来时返回 0（那一行按最小行高显示，放不下的文字以省略号结尾）
   */
  private textHeight(text: string, cellWidth: number): number {
    if (text.length === 0) {
      return 0;
    }
    try {
      const size: SizeOptions = this.getUIContext().getMeasureUtils().measureTextSize({
        textContent: text,
        fontSize: BODY_FONT_SIZE,
        maxLines: BODY_MAX_LINES,
        constraintWidth: cellWidth - CELL_PADDING_H * 2
      } as MeasureOptions);
      const height = Number(size.height);
      return Number.isNaN(height) ? 0 : height;
    } catch (e) {
      return 0;
    }
  }

  /**
   * 每一行的内容实际需要的高度（vp，含上下内边距）
   * 左右两边共用这一份行高，表头和数据行才能对齐
   */
  @Computed get rowHeights(): number[] {
    return this.rows.map((row: DnsTestRow): number => {
      const resultText = row.failed && row.result.length === 0 ? '解析失败' : row.result;
      const content = Math.max(this.textHeight(row.server, COL_SERVER_WIDTH),
        this.textHeight(resultText, COL_RESULT_WIDTH));
      return Math.max(MIN_ROW_HEIGHT, Math.ceil(content) + CELL_PADDING_V * 2);
    });
  }

  build() {
    Column({ space: '4vp' }) {
      Row() {
        // 左侧固定列：表头 + 各行的行名，左右滑动时始终可见
        Column() {
          this.headerCell('来源', COL_SOURCE_WIDTH, true)
          ForEach(this.rows, (row: DnsTestRow, index: number) => {
            Column() {
              Text(row.label)
                .fontSize('11fp')
                .fontColor(row.failed ? $r('app.color.wg_status_error') : Color.White)
                .backgroundColor(row.failed ? Color.Transparent : $r('app.color.wg_new_card_item_select_color'))
                .border(row.failed ? { width: 1, color: $r('app.color.wg_status_error') } : undefined)
                .borderRadius('5vp')
                .padding({ left: '5vp', right: '5vp', top: '1vp', bottom: '1vp' })
                .maxLines(1)
            }
            .width(COL_SOURCE_WIDTH)
            .height(this.rowHeights[index])
            .justifyContent(FlexAlign.Center)
            .alignItems(HorizontalAlign.Center)
            .border({
              width: { left: 1, right: 1, bottom: 1 },
              color: $r('app.color.wg_input_border')
            })
          }, (row: DnsTestRow) => row.label)
        }
        .alignItems(HorizontalAlign.Center)

        // 右侧：表头 + 数据，放在横向滚动区域里，窄屏时左右滑动查看
        Scroll() {
          Column() {
            Row() {
              this.headerCell('目标 DNS', COL_SERVER_WIDTH, false)
              this.headerCell('解析结果', COL_RESULT_WIDTH, false)
            }
            ForEach(this.rows, (row: DnsTestRow, index: number) => {
              Row() {
                this.textCell(row.server.length > 0 ? row.server : '—', COL_SERVER_WIDTH,
                  this.rowHeights[index], false)
                this.textCell(row.failed && row.result.length === 0 ? '解析失败' : row.result,
                  COL_RESULT_WIDTH, this.rowHeights[index], row.failed)
              }
            }, (row: DnsTestRow) => row.label)
          }
          .alignItems(HorizontalAlign.Start)
        }
        .scrollable(ScrollDirection.Horizontal)
        .scrollBar(BarState.Auto)
        .layoutWeight(1)
        .align(Alignment.TopStart)
      }
      .width('100%')
      .alignItems(VerticalAlign.Top)

      // 补充说明（如"采用：解析结果为私网地址，已改用公网 DNS"）
      ForEach(this.rows, (row: DnsTestRow) => {
        if (row.note.length > 0) {
          Text(`${row.label}：${row.note}`)
            .fontSize('11fp')
            .fontColor($r('sys.color.font_secondary'))
            .width('100%')
        }
      }, (row: DnsTestRow) => `note-${row.label}`)
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
  }

  /** 表头单元格。fixedColumn 为 true 的是左侧固定列的表头（多一条左边框） */
  @Builder
  headerCell(title: string, width: number, fixedColumn: boolean) {
    Text(title)
      .fontSize('11fp')
      .fontColor($r('sys.color.font_secondary'))
      .fontWeight(FontWeight.Medium)
      .width(width)
      .height(HEADER_HEIGHT)
      .padding({ left: CELL_PADDING_H, right: CELL_PADDING_H })
      .maxLines(1)
      .textOverflow({ overflow: TextOverflow.Ellipsis })
      .align(Alignment.Start)
      .border({
        width: fixedColumn
          ? { top: 1, left: 1, right: 1, bottom: 1 }
          : { top: 1, right: 1, bottom: 1 },
        color: $r('app.color.wg_input_border')
      })
  }

  /** 数据单元格：文字最多 BODY_MAX_LINES 行，放不下以省略号结尾 */
  @Builder
  textCell(text: string, width: number, height: number, failed: boolean) {
    Text(text)
      .fontSize(BODY_FONT_SIZE)
      .fontColor(failed ? $r('app.color.wg_status_error') : $r('app.color.wg_status_ok'))
      .width(width)
      .height(height)
      .padding({
        left: CELL_PADDING_H, right: CELL_PADDING_H, top: CELL_PADDING_V, bottom: CELL_PADDING_V
      })
      .maxLines(BODY_MAX_LINES)
      .textOverflow({ overflow: TextOverflow.Ellipsis })
      .wordBreak(WordBreak.BREAK_ALL)
      .align(Alignment.Start)
      .border({
        width: { right: 1, bottom: 1 },
        color: $r('app.color.wg_input_border')
      })
  }
}
