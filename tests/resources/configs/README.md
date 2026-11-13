# conf 官方格式全场景配置库

本目录是 WireGuard 配置文件解析/导出的**全场景回归用例库**，配合 `tests/test_conf_corpus.cpp` 运行。
任何对 `src/wg/tools/conf_file.*`（解析/校验/序列化）的修改，提交前必须走一遍完整测试（跑法见文末）。

## 命名约定

| 前缀 | 断言（test_conf_corpus.cpp） |
|---|---|
| `ok_` | 解析成功 + 官方格式导出成功 + 导出串再解析再导出与首次完全一致（round-trip 幂等） |
| `fail_` | 解析必须抛 `WGException`（不允许 std 异常逃逸到 NAPI 层） |

## 覆盖矩阵

### ok 组（30 个）

| 文件 | 场景 | 官方语义 | 本App行为 |
|---|---|---|---|
| ok_minimal_v4 | 最小合法配置（v4） | 合法 | ✓ |
| ok_address_v4_no_cidr | Address 无掩码 | wg-quick 自动 /32 | ✓ cidr=-1，VPN 创建期补默认掩码 |
| ok_address_v6_single | IPv6 单地址 | 合法 | ✓ |
| ok_address_dual_stack | 双栈逗号分隔（含空格） | 合法 | ✓ `10.0.0.2/24, fd00::2/64` |
| ok_address_multi_lines | 两行 Address | 多行累加 | ✓ 累加进 ipAreas |
| ok_dns_v4_v6 | DNS v4+v6 混合 | 合法 | ✓ |
| ok_dns_multi_line | 两行 DNS | 累加 | ✓ |
| ok_dns_with_domain | DNS 含域名（搜索域） | wg-quick 接受域名作搜索域 | ✓ 非 IP 条目跳过（本应用不支持搜索域） |
| ok_dns_empty | `DNS =` 空值 | 合法 | ✓ |
| ok_listen_mtu | ListenPort + MTU | 合法 | ✓ |
| ok_endpoint_domain | 域名:port 端点 | 合法 | ✓ |
| ok_endpoint_v6_bracket | `[v6]:port` 端点 | 官方格式 | ✓ |
| ok_endpoint_no_port | 端点无端口 | 官方必填端口 | **宽松兼容**：默认 80（差异#6） |
| ok_allowedips_all_routes | `0.0.0.0/0, ::/0` 全路由 | 合法 | ✓ |
| ok_allowedips_bare_ip | 裸 IP 路由 | 隐含 /32、/128 | ✓ 按族补默认掩码（差异#3 已修复） |
| ok_allowedips_multi_lines | 两行 AllowedIPs | 累加 | ✓ |
| ok_keepalive_off | `PersistentKeepalive = off` | off=0 | ✓（差异#2 已修复） |
| ok_keepalive_zero | keepalive=0 | 不发心跳 | ✓ |
| ok_keepalive_max | keepalive=65535 | 上界 | ✓ |
| ok_presharedkey_official | `PresharedKey` 官方拼写 | 官方 | ✓ 导出亦官方拼写 |
| ok_presharedkey_variant | `PreSharedKey` 变体拼写 | 非官方 | ✓ 宽松接受 |
| ok_case_insensitive | 全小写键名/节名 | 官方不敏感（strcasecmp） | ✓（差异#1 已修复） |
| ok_comments_crlf | #注释/行内注释/空行/CRLF | 合法 | ✓ |
| ok_excluded_applications | ExcludedApplications 多值 | Android 官方客户端扩展 | ✓ 与官方 Android 互导 |
| ok_included_applications | IncludedApplications | Android 扩展 | ✓ |
| ok_legacy_brackets | 历史版本导出的带方括号 v6 | 非官方 | ✓ 剥括号兼容（自导自入修复） |
| ok_multiple_peers | 多 Peer | 合法 | ✓ |
| ok_duplicate_keys_last_wins | 两行 ListenPort | last-wins | ✓ |
| ok_wgquick_extra_keys | FwMark/Table/PreUp/PostUp/PreDown/PostDown/SaveConfig | wg-quick 键 | **忽略**（客户端不执行脚本，差异#8） |
| ok_duplicate_peer_dedup | 同公钥两个 [Peer] 段 | wg 报错 | ✓ 宽松去重 |

### fail 组（16 个）

| 文件 | 场景 | 拒绝原因 |
|---|---|---|
| fail_no_private_key | 缺 PrivateKey | 校验必填 |
| fail_no_address | 缺 Address | 客户端语义必填（差异#7） |
| fail_no_peer | 无 [Peer] | 校验必填 |
| fail_peer_no_publickey | Peer 缺 PublicKey | 校验必填 |
| fail_peer_no_allowedips | Peer 缺 AllowedIPs | 校验必填 |
| fail_peer_no_endpoint | Peer 缺 Endpoint | 客户端语义必填（差异#7） |
| fail_bad_base64_key | 私钥非法 base64 | WGException |
| fail_cidr_v4_over32 | v4 掩码 /33 | 范围校验 |
| fail_cidr_v6_over128 | v6 掩码 /129 | 范围校验 |
| fail_endpoint_invalid | Endpoint 非法字符 | 格式校验 |
| fail_endpoint_port_over | 端口 65536 | 范围校验 |
| fail_keepalive_over65535 | keepalive 65536 | 范围校验 |
| fail_allowedips_invalid_addr | `AllowedIPs = foo` | 解析前预校验（差异#5 已修复，不再静默成 0.0.0.0/32） |
| fail_mtu_not_number | `MTU = auto` | parseIntOrThrow → WGException（差异#2 已修复） |
| fail_listenport_not_number | `ListenPort = random` | 同上 |
| fail_address_invalid | `Address = not-an-ip` | 校验全零地址 |

## 与官方 WireGuard 的差异总表

### 已修复（本轮，随测试锁死）

| # | 项 | 官方 | 修复前 | 修复后 |
|---|---|---|---|---|
| 1 | 键名/节名大小写 | 不敏感 | 精确匹配，小写键被忽略 | toLower 统一比较 |
| 2 | 数值字段非法值（`off`/`auto`等） | off 合法（keepalive）；其余报错 | std::stoi 抛 std 异常，可能经 NAPI 逃逸 | keepalive off→0；全部 parseIntOrThrow→WGException |
| 3 | AllowedIPs 裸 IP | 隐含 /32、/128 | cidr=-1 被校验拒绝 | 按族补默认掩码 |
| 4 | DNS 含域名条目 | wg-quick 作搜索域 | 整包解析失败 | 跳过非 IP 条目，IP 条目保留 |
| 5 | AllowedIPs 非法地址 | 报错 | 静默成 0.0.0.0/32 | 解析前预校验（注意：合法的 `0.0.0.0/0` 不受影响，预校验在字符串层） |

### 保留差异（有意为之，客户端语义）

| # | 项 | 官方 | 本App | 理由 |
|---|---|---|---|---|
| 6 | Endpoint 无端口 | 必填 | 默认 80 | 客户端便利；80 端口无 WireGuard 服务，实际影响可忽略 |
| 7 | 无 Address / Peer 无 Endpoint / 无 AllowedIPs | wg 工具层可选 | 必填 | 手机客户端语义：不能发起连接的配置无意义 |
| 8 | FwMark/Table/PreUp/PostUp/PreDown/PostDown/SaveConfig | wg-quick 键 | 忽略 | 客户端不执行 shell 脚本（安全），路由由 vpnExtension 管理 |
| 9 | Address 数量 | 任意 | 导入任意；编辑保存限 v4/v6 各一 | 隧道接口地址语义 + 编辑页单框 UX |
| 10 | 同公钥重复 Peer | wg 报错 | 静默去重 | 宽松导入 |
| 11 | App 私有键 ConfigName | 无 | 解析（导出不写） | 兼容历史自导出格式 |

### 已兼容（无差异）

- 多行 Address/DNS/AllowedIPs 累加；其他重复键 last-wins
- `PresharedKey` 官方拼写 + `PreSharedKey` 变体；导出官方拼写
- Endpoint `[v6]:port` 官方格式（导出保留方括号）；Address/DNS/AllowedIPs 导出无括号裸 v6（官方格式）
- ExcludedApplications/IncludedApplications（官方 Android 客户端扩展键）
- `#` 整行/行内注释、空行、CRLF 行尾、键值两侧空白

## 完整测试跑法（提交前必跑）

```bash
# WSL 内执行（Docker cpp14-dev 工具链）
docker run --rm -v /mnt/c/Users/Leojay/workspace-wireguard/wireguard-CLJF:/work cpp14-dev:latest \
  bash -c "cd /work && cmake -S . -B build-docker -DCMAKE_BUILD_TYPE=Release && \
           cmake --build build-docker -j4 && \
           ctest --test-dir build-docker --output-on-failure"
```

只跑本套：`ctest --test-dir build-docker -R conf_corpus --output-on-failure`

注意：增量场景 /mntC 挂载较慢，改 .cpp 后全链（编译+测试）可能超过 10 分钟，耐心等待或分步执行。

## 三层测试体系（本语料为单一事实源）

| 层 | 位置与跑法 | 验证内容 |
|---|---|---|
| L1 C 纯逻辑 | Docker `ctest -R conf_corpus`（64 例） | conf 解析/导出/round-trip 幂等的 C 层规则 |
| L2 ArkTS 参数级规则 | `sh platform-harmonyos/tests/run-local-unit-test.sh`（106 例，pre-commit 强制） | 读写校验（readIpArea/readIpAreaList）、回退/迁移/文本化、跨层参数规则一致 |
| L3 ArkTS 整链能力 | ohosTest 设备测试（wg_tunnel/src/ohosTest，需真机/模拟器在线） | 用户 conf → `WireGuard.readWgConf`（真 .so + 真 napi 胶水）读取断言 + appFilterMode 导入物化 → `dbConfig2ConfFileContent` 导出 → 再导回逐字段一致 → fail 全拒绝 |

- L3 运行（设备在线后）：
  `python <hmos-instrument-test skill>/scripts/run_instrument_test.py --project-path <platform-harmonyos 绝对路径> --module wg_tunnel --no-coverage --scope ConfRoundTrip`
- 语料经 `platform-harmonyos/tests/gen-conf-corpus.sh` 生成内嵌数据，**双写** wg_tunnel/src/test（L2 LocalUnit）与 wg_tunnel/src/ohosTest（L3 设备测试），每次 LocalUnit 前自动再生成。

## 新增用例流程

1. 在本目录加 `ok_xxx.conf` 或 `fail_xxx.conf`；
2. `tests/test_conf_corpus.cpp` 对应清单数组加一行（L1）；
3. L2/L3 语料自动驱动（重跑 LocalUnit 即再生成），无需改清单；
4. 本 README 覆盖矩阵加一行（如有新差异类别，同步更新差异总表）；
5. Docker 完整测试 + LocalUnit 全绿后提交；设备在线时补跑 L3。
