#!/bin/sh
# 从仓库根 tests/resources/configs（C 侧语料，单一事实源）生成 ArkTS LocalUnit 语料数据模块
# wg_tunnel/src/test/ConfCorpusData.ets（LocalUnit 无法运行期读取任意文件，编译期内嵌）。
#
# 被 tests/run-local-unit-test.sh 在每次 LocalUnit 前调用——语料变更自动同步，
# 生成结果随仓库提交；若工作区出现本文件 diff，说明语料改了但未提交同步。
set -e
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
PROJECT_ROOT=$(cd "$SCRIPT_DIR/.." && pwd)   # platform-harmonyos 工程根
CORPUS_DIR="$PROJECT_ROOT/../tests/resources/configs"
OUT="$PROJECT_ROOT/wg_tunnel/src/test/ConfCorpusData.ets"

if [ ! -d "$CORPUS_DIR" ]; then
  echo "语料目录不存在: $CORPUS_DIR（需与 C 侧 test_conf_corpus 共用同一份配置）" >&2
  exit 1
fi

OUT_DEVICE="$PROJECT_ROOT/wg_tunnel/src/ohosTest/ets/test/ConfCorpusData.ets"

# 将单个 conf 文件内容转义为 ArkTS 字符串字面量（\r 剥除、\ 与 " 转义、行尾拼 \n）
emit_case() {
  name=$1
  printf '  { name: "%s", content: "' "$name"
  sed -e 's/\r$//' "$CORPUS_DIR/$name" | awk '
    { gsub(/\\/,"\\\\"); gsub(/"/,"\\\""); printf "%s\\n", $0 }
    END { printf "\"" }
  '
  printf ' },\n'
}

{
  echo "/* 本文件由 tests/gen-conf-corpus.sh 自动生成，勿手改。"
  echo " * 语料源：仓库根 tests/resources/configs（C 侧 conf_corpus 与 ArkTS 侧共用单一事实源）。"
  echo " * 新增语料：configs/ 加文件 → C 侧 test_conf_corpus.cpp 清单加一行 → 重跑 LocalUnit 自动再生成本文件 */"
  echo "export interface CorpusCase {"
  echo "  name: string;"
  echo "  content: string;"
  echo "}"
  echo "export const OK_CASES: CorpusCase[] = ["
  for f in "$CORPUS_DIR"/ok_*.conf; do
    [ -e "$f" ] || continue
    emit_case "$(basename "$f")"
  done
  echo "];"
  echo "export const FAIL_CASES: CorpusCase[] = ["
  for f in "$CORPUS_DIR"/fail_*.conf; do
    [ -e "$f" ] || continue
    emit_case "$(basename "$f")"
  done
  echo "];"
} > "$OUT"

OK_COUNT=$(ls "$CORPUS_DIR"/ok_*.conf 2>/dev/null | wc -l | tr -d ' ')
FAIL_COUNT=$(ls "$CORPUS_DIR"/fail_*.conf 2>/dev/null | wc -l | tr -d ' ')
# 双写：LocalUnit（wg_tunnel/src/test）与设备整链测试（wg_tunnel/src/ohosTest）共用同一份生成内容
cp "$OUT" "$OUT_DEVICE"
echo "conf 语料已生成: wg_tunnel/src/test/ConfCorpusData.ets + wg_tunnel/src/ohosTest/ets/test/ConfCorpusData.ets (ok=$OK_COUNT, fail=$FAIL_COUNT)"
