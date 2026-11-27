# ArkTS 本地单元测试（Hypium LocalUnit）

## single-flight-loop：SingleFlightLoop 行为测试

被测对象为**真实源文件** `wg_tunnel/src/main/ets/keepalive/SingleFlightLoop.ets`
（保活检查与通知发布的共用调度器，单飞行信号循环）。

- 测试用例：`wg_tunnel/src/test/SingleFlightLoop.test.ets`（注册于同目录 `List.test.ets`）
- 依赖处理：`@ohos.hilog`（LLog 的底层）在本地测试环境不可用，经
  `wg_tunnel/src/mock/mock-config.json5` 在测试构建期替换为 `src/mock/Hilog.mock.ets` 空实现
- 无需设备/模拟器，本地直接运行（LocalUnit）

## 运行

```bash
sh platform-harmonyos/tests/run-local-unit-test.sh
```

或直接使用 hvigor 命令（工程根 = `platform-harmonyos/`，需 `DEVECO_SDK_HOME`）：

```bash
hvigorw test -p module=wg_tunnel -p coverage=false
```

⚠️ hvigor 在用例失败时退出码仍可能为 0，**以结果文件为准**：
`wg_tunnel/.test/default/intermediates/test/coverage_data/test_result.txt`（`Tests run: ..., Failure: 0` 才算通过）。

## 用例组织（21 个行为级用例）

**同一场景的多条行为断言拆分为独立 `it`，用例名 = 被验证的行为**——DevEco Studio
测试面板的用例树本身就是"验证了哪些行为"的清单（每个 ✓ 对应一条被验证的行为），
失败时面板直接显示该行为用例的 `Assert.message` 原因（期望/实际/语义）。
同组 it 复用同一场景函数（确定性时序，各 it 独立重跑场景，总耗时约 15s）。

| 分组 | 用例（树中可见） | 验证的行为 |
|---|---|---|
| T1 基线 | a/b/c | 空闲周期持续触发≥2轮 / 来源恒为idle / 相邻轮间隔从上一轮结束重新起算 |
| T2 睡眠期信号 | a/b | 恰执行一轮 / 来源透传switchOn |
| T3 | — | 睡眠期10个信号合并为1轮 |
| T4 执行期信号 | a/b/c | 执行期仅挂起轮在跑 / mid信号丢弃不补跑 / 下一轮idle于轮结束+maxWait触发 |
| T5 不足minGap | a/b | 恰两轮 / 推迟轮间隔≥minGap下限 |
| T10 未启动风暴 | — | 10连发仍单飞行（bootstrap互斥回归） |
| T11 stop后迟到信号 | a/b | 保底恰一轮且来源late / 不进入周期轮询 |
| T12 | — | start三重调用仍单循环节奏 |
| T13 | a/b | stop后完全静止 / 重新start周期恢复 |
| T14 长轮次 | a/b | 轮时长>maxWait不叠加 / 下一轮=轮结束+maxWait |
| T15 defer窗口 | a/b | 窗口内信号丢弃、推迟轮照常执行 / 间隔≥minGap下限 |
| T16 快速重启 | — | stop→立即start不产生双循环（epoch代际校验：旧代循环强制退场；start幂等保留首循环，stop后start可重启） |

本地引擎定时器精度低于 Node，T1 轮数断言写"≥2"；间隔断言（≥ maxWait/minGap 下限）承担"计时随轮重启"的精确校验。

### 输出去向（重要）

- **DevEco Studio 测试面板**：显示用例树（21 项行为 ✓/✗）+ 失败时的 message 原因。
  **用例内的 console 输出不会显示在面板上**——LocalUnit runner 将其重定向至
  coverage.log，属框架行为。
- **阶段性流程输出**（每场景的参数/实测值）：位于
  `wg_tunnel/.test/default/intermediates/test/coverage_data/coverage.log`
  （IDE 中可直接打开该文件），或运行 `run-local-unit-test.sh` 在终端查看提取后的
  行为明细（各用例结果表 + 行为明细 + 汇总，失败时单独打印失败原因块）。

### 官方文档依据（devecocli docs 可检索）

- `unittest-guidelines`（单元测试框架使用指导）→ 常见问题 →
  **"用例中增加的打印日志在用例结果之后才打印"**：官方支持用例内日志打印，
  但异步用例（调异步接口）的日志可能延迟到用例结果之后才显示——本套件全部
  为异步时序用例，正属此场景；官方建议异步调用封装为 Promise（已遵循）。
- 同文档"框架日志输出字段"：面板解析的是 `OHOS_REPORT_STATUS` 协议，其中
  `stream` 字段官方语义 = "当前用例发生错误时记录错误信息"——即面板协议通道
  只承载用例名与错误信息，普通 console 文本不在协议内。因此本套件将行为
  编码进用例名、失败原因编码进 `Assert.message`，是与框架设计一致的可见性方案。

## 输出结构（每个用例自解释）

`run-local-unit-test.sh` 在测试结束后从 runner 日志（`coverage.log`）提取行为明细：

```
[T4] ===== 干扰-执行期信号：丢弃不补跑，下一轮=本轮结束+maxWait =====   ← 测什么
[T4] 参数: maxWait=200ms, minGap=10ms                                  ← 参数
[T4] 流程: start → 30ms后signal(switchOn，轮内人为挂起) → …            ← 步骤
[T4] 实测(执行中): 来源=["switchOn"]（switchOn轮挂起中）               ← 阶段性实测值
[T4] 实测(计时后): 来源=["switchOn","idle"]（下一轮应为idle，…）
[T4] ✓ 通过: 执行期丢弃 + 下一轮从本轮结束重新计时                     ← 行为级通过标记
```

断言全部失败即用例失败，`Assert.message()` 携带具体原因（期望/实际/语义），
结果文件失败块格式：`message: <原因>, Error in <用例>, expect X equals Y` + 堆栈；
脚本失败时单独打印"失败原因"块并以非零码退出。

## 强制保障（pre-commit hook）

`pre-commit` 检测到暂存区包含 `SingleFlightLoop.ets`、`wg_tunnel/src/test/` 或本目录变更时，
自动调用 `run-local-unit-test.sh`，失败则阻止提交。hook 安装在本仓库 git 公共目录
（两个 worktree 共享），重新克隆后需重新安装：

```bash
cp platform-harmonyos/tests/pre-commit "$(git rev-parse --git-common-dir)/hooks/pre-commit"
chmod +x "$(git rev-parse --git-common-dir)/hooks/pre-commit"
```

临时跳过（不建议）：`git commit --no-verify`。

## 约定

**修改 `SingleFlightLoop.ets` 的任何调度逻辑，必须先跑本测试且全绿后才能提交。**
扩展调度行为时同步新增用例。文档检索可用 `devecocli docs search "单元测试"` /
`devecocli docs read <documentId>`（Local Test、Mock 能力等官方文档已本地化）。

## ohosTest（设备侧测试）

`wg_tunnel/src/ohosTest` 与 `entry/src/ohosTest` 为设备/模拟器上的 Instrument Test
目录（需连接设备，`hvigorw onDeviceTest -p module=wg_tunnel -p coverage=false
-p scope=<套件>#<用例>` 或 DevEco Studio 运行）。本调度器的纯逻辑语义由 LocalUnit
覆盖；涉及系统能力（backgroundTaskManager 回收、通知锚点等）的平台行为验证仍走
真机回归清单。

## NetProbe：连通性探针（HTTP + UDP）

验证「能否经 WireGuard 隧道主动访问手机上**应用进程**里的服务」。

背景：HarmonyOS 按 socket 属主 uid 决定回包是否进三方 VPN 的虚拟网卡——应用 uid 的
socket 回包走隧道；内核生成的回包、`hdc shell` 与系统进程的回包走物理网络。所以
被访问的服务必须跑在应用进程里才有意义；而手机与 WireGuard 服务端在同一个局域网时，
不走隧道的回包也会被路由器"顺手"还原，造成"连得上"的假象。

探针是应用的正式功能，**所有构建可见、默认关闭**：在应用「设置 → 连通性探针」里打开开关。
它是应用主进程里的一个**独立服务，不依附 VPN 进程**，VPN 没连接也能单独打开。
开关状态持久化，重启应用后自动恢复。

**后台限制**：主进程退到后台可能被系统冻结，冻结期间不响应（设置页状态行仍显示运行中）。
VPN 运行期间有长时任务保活，一般不会被冻结。

| 文件 | 说明 |
|---|---|
| `wg_tunnel/src/main/ets/probe/NetProbeServer.ets` | 服务实现：HTTP（TCP 18080）与 UDP（18081）的监听与应答 |
| `wg_tunnel/src/main/ets/probe/NetProbeService.ets` | 独立服务：持有开关与运行状态，按持久化的开关启停（`EntryAbility` 里恢复/停止） |
| `wg_tunnel/src/ohosTest/ets/test/NetProbe.test.ets` | `loopback_selfcheck`：本机回环自检，证明两个接口能收能发 |
| `tests/netprobe-client.mjs` | PC 端客户端，访问两个接口并判读是否经隧道，零依赖（Node ≥ 18） |

**接口**（手机端，端口可在脚本参数里改）：

| 协议 | 端口 | 接口 | 应答 |
|---|---|---|---|
| TCP | 18080 | 任意 HTTP 请求（浏览器直接打开 `http://<隧道地址>:18080/` 也行） | `200` JSON：请求行 `method`/`path`、手机看到的对端地址 `peer` |
| UDP | 18081 | 任意数据报 | JSON：载荷文本 `echo`、对端地址 `peer` |

TCP 另有一个兜底：连接建立后 400ms 内没读到请求行，就直接回一个通用应答（不带请求行），
约 2 秒后关闭——给只测「能否连上」、不发数据的客户端用。

**运行**：

1. 在应用「设置 → 连通性探针」打开开关，确认状态行显示「运行中：TCP 18080 / UDP 18081」。
2. PC 端访问（工作目录任意，参数是手机的隧道地址）：

```bash
node platform-harmonyos/tests/netprobe-client.mjs 10.3.4.5              # 访问一轮
node platform-harmonyos/tests/netprobe-client.mjs 10.3.4.5 --count 3    # 重复 3 轮
```

3. 用完回到设置里关闭开关。

**结果怎么读**：看客户端输出里的「请求来源」一行。

- 「经过了中转/伪装（走 WireGuard 隧道）」：手机看到的对端是服务端的隧道地址
  （如 `10.3.4.1`），与 PC 出口地址不同——请求确实穿过了隧道。
- 「直达，未经隧道」：手机看到的对端就是 PC 自己的地址。
- 「服务端没有返回对端地址，无法判读路径」：TCP 应答可能不带对端地址，此时路径看 UDP 的结果。

要得到可靠结论，**关掉手机 WiFi 用蜂窝网络再跑一次**：同一局域网下的结果不可信。

**排障**：连不上时先看服务有没有真的在监听（端口 18080 的十六进制是 `46A0`，18081 是 `46A1`）：

```bash
hdc shell "grep -i -E ':46A[01]' /proc/net/tcp /proc/net/udp"     # 有监听行 = 服务在
hdc shell hilog -x | grep -a "app:NetProbe"                        # 每个连接/请求的日志
```

有监听、能握手但不应答时，日志里会有 `TCP 应答失败` / `UDP 应答失败` 及错误码。
手机锁屏时测试界面起不来（hvigor 报 `00507003` 解锁屏幕失败），跑 ohosTest 需先解锁。
应用日志缓冲只有几十秒，要边复现边抓。

**踩坑记录（2026-11-27 真机，Mate 80 Pro Max）**：

- `/proc/net/tcp` 里的端口是十六进制：18080=`46A0`、18081=`46A1`。按 `46B0` 去搜会得出
  「没有监听」的错误结论。
- `UDPSendOptions` 只有 `data` 和 `address`（`NetAddress`）两个有效字段，**端口必须写在
  `address` 对象里**。写成外层 `port` 再用 `as socket.UDPSendOptions` 强转，编译能过，
  运行时报 `2301022 Invalid argument`。不要对 SDK 的参数对象用 `as` 强转。
- **解析请求不能复用 `bytesToText()`**：它为了把内容放进应答体，会把换行替换成空格。
  用它来找请求行的结束符永远找不到，请求一直被当成「没收完」——表现是握手成功、
  永不应答、没有任何报错日志。TCP 从第一版起不应答就是这个原因。请求解码要用保留
  换行的 `decodeRequest()`。
- **排障日志要打在分支的最前面**：当时「找到换行 → 处理请求」这行日志打在找到换行
  之后，收包回调明明触发了却看不到任何记录，于是被误判成「收包事件不触发」并归咎于
  平台。实测 `TCPSocketServer` accept 出来的连接，应用在前台、后台收包事件都正常。
- 在 PC 上自测客户端时，不要在一个 node 脚本里再启动另一个 node 跑客户端（这个环境里
  孙进程的回环连接到不了假服务），假服务和客户端各自作为独立进程启动即可。开发机上
  18080/18081 被 MemOS MCP 占用，假服务用系统分配的端口，用完记得关进程。
