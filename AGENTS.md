# wg-harmonyos 分支与修改流程规则

每次进入本项目做任何修改前，必须先按本规则路由分支。规则经用户确认（2026-09-24），变更需用户明确同意。

## 分支拓扑

| 分支 | 角色 | 是否可直接修改 |
|------|------|----------------|
| `master-cpp` | C/C++ 跨平台核心（native 源码、libwg_tunnel 等） | ✅ C 代码唯一修改点 |
| `harmony-app/open-core` | 鸿蒙开源核心 App（默认功能：entry、wg_ui、wg_tunnel、docs 等） | ✅ 默认 app 改动的唯一修改点 |
| `harmony-app/master-custom` | 定制/付费版壳（entry_custom、wg_custom 等） | ✅ 仅定制/付费功能，且须先合并 open-core |
| `master` | 开源发布分支 | ❌ 只接受合并，不直接修改 |

## 按当前分支定位工作（检出哪个分支，就改哪个域）

本文件在 `master-cpp` / `harmony-app/open-core` / `harmony-app/master-custom` / `master`
四个分支保持同一份，无论检出哪个分支都必须遵守：

- 检出 `master-cpp` → 本分支只改 C/C++ 核心，改完依次合并 open-core、custom（见路由3）。
- 检出 `harmony-app/open-core` → 本分支改 App 默认功能（见路由1）。
- 检出 `harmony-app/master-custom` → 本分支只改定制/付费功能，动手前先合并 open-core（见路由2）。
- 检出 `master` → 不直接修改，仅接受合并（见路由4）。

## 修改路由（先判断改什么，再选分支）

1. **App 默认功能**（鸿蒙 ArkTS / UI / HAR / 资源 / 构建脚本 / 文档）：
   在 `harmony-app/open-core` 修改并提交。
2. **定制-付费功能**：
   先把 `harmony-app/open-core` 合并入 `harmony-app/master-custom`（保证基线最新），
   然后在 `harmony-app/master-custom` 上修改提交。
3. **C/C++ 代码**：
   必须在 `master-cpp` 修改提交，然后**依次合并**：
   `master-cpp` → `harmony-app/open-core` → `harmony-app/master-custom`。
4. **开源发布**：
   `master` 接受 `master-cpp` 与 `harmony-app/open-core` 的合并并进行开源
   （github 远端为开源发布目标；origin 为开发主远端）。

合并方向永远自下而上（cpp → open-core → custom；master 只收 cpp/open-core）。
禁止把 custom 的定制内容反向带入 open-core / master-cpp / master。

## 操作要点

**C/C++ 编译（绝对规则，无例外）**：任何 C/C++ 代码的编译与测试必须使用 Docker 镜像
`cpp14-dev:latest`（C++14 工具链）执行，**禁止在 Windows 原生直接编译**（MSVC 缺 POSIX 头，
本仓库 C 核心为 Linux/鸿蒙 NDK 目标）。标准用法：

```bash
docker run --rm -v <仓库绝对路径>:/work cpp14-dev:latest \
  bash -c "cd /work && cmake -S . -B build-docker -DCMAKE_BUILD_TYPE=Release && cmake --build build-docker -j4"
```

（WSL 内执行；镜像内 cmake 3.28 + g++ 13.3。鸿蒙侧整包构建 assembleHap 走 NDK，不受此规则约束。）

**C/C++ 静态分析与格式化（绝对规则）**：提交前必须通过 clang-tidy 静态分析与 clang-format 格式化检查。

```bash
# 格式化（提交前必须执行，与 CLion Ctrl+Alt+L 共享 .clang-format 规范）
clang-format -i <变更的 .h/.cpp 文件>

# 静态分析（检查但不自动修改）
clang-tidy <变更的 .cpp 文件> -- -I src/wg -I src/wg-rpc -I src/wg-controller
```

⚠️ **镜像待补装工具**：`cpp14-dev:latest` 镜像当前**缺少** `clang-format` 和 `clang-tidy`。
需在镜像创建项目中添加以下包后重建镜像（待办，用户找镜像创建项目后新会话执行）：
```
apt-get install -y clang-format clang-tidy   # 或 pip install clang-format clang-tidy
```
补装前临时方案：格式化由 CLion Ctrl+Alt+L 手动执行（`.clang-format` 文件已在仓库根）；
静态分析问题在 CLion IDE 中人工修复。

- 跨分支搬运改动前，先 `git diff <分支A> <分支B> -- <目标路径>` 确认目标文件在两分支无差异，
  再用 stash/apply 或补丁方式搬运，避免冲突。
- `wg_tunnel` 的 LocalUnit 单测由 pre-commit 钩子强制运行（`platform-harmonyos/tests/run-local-unit-test.sh`，
  仅 harmony-app 分支有此钩子），提交前自动验证，失败不落库。
- 本文件为全仓规则，四个分支保持同一份内容：修改后从 `harmony-app/open-core` 提交，
  custom 走合并，`master-cpp` 与 `master` 直接同步同一内容（docs-only，勿夹带代码）。

## 未来平台扩展

后续若有其他平台开源（如 Android），沿用同一拓扑与流程，仅更换命名空间
（例如 `android-app/open-core`、`android-app/master-custom`；C 核心仍收敛在 `master-cpp`）。
