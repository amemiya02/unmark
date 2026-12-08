# 开发指南

[English](../development.md) · **简体中文**

- [工具链](#工具链)
- [构建](#构建)
- [测试](#测试)
- [开发者沙盒](#开发者沙盒)
- [桌面应用](#桌面应用)
- [添加新语言](#添加新语言)
- [版本与发布](#版本与发布)

## 工具链

| 工具 | 版本 |
| --- | --- |
| Windows | 10 1809+ 或 11，x64 |
| MSVC | Visual Studio 2022 或 Build Tools 2022（C++23：`std::expected`、`std::format`） |
| CMake / Ninja | 3.28+ / 任意较新版本 |
| vcpkg | 清单模式，基线固定在 `vcpkg-configuration.json` 中（wil、sqlite3、nlohmann-json、spdlog、catch2） |
| .NET SDK | 10 或更高版本（应用的目标框架为 `net10.0-windows10.0.22621.0`） |

`scripts\devenv.ps1` 会通过 `vswhere` 查找 Visual Studio，进入其开发者 Shell；如果 `VCPKG_ROOT` 尚未指向可用的 vcpkg，则改用 Visual Studio 自带的 vcpkg。每个 PowerShell 会话中只需以点源（dot-source）方式执行一次。

## 构建

```powershell
. .\scripts\devenv.ps1
cmake --preset x64-debug
cmake --build --preset x64-debug
```

`scripts\build.ps1 [-Preset <name>] [-NoTest] [-Clean]` 将配置、构建和测试封装为一条命令。

| 预设 | `UNMARK_ALLOW_UNSIGNED_CLIENTS` | `UNMARK_DEV_HARNESS` | 用途 |
| --- | --- | --- | --- |
| `x64-debug` | ON | ON | 日常开发 |
| `x64-release-dev` | ON | OFF | 优化构建；用于未签名的 0.x 发布版本 |
| `x64-release` | OFF | OFF | 带代码签名的正式发布 |

构建时所有警告均视为错误，并静态链接 CRT（`x64-windows-static`）。每个可执行文件都启用了 `/guard:cf`、`/CETCOMPAT` 和 `/DEPENDENTLOADFLAG:0x800`，并带有版本资源和 Unmark 图标（`assets/brand/unmark.ico`）。

## 测试

```powershell
ctest --preset x64-debug                          # 所有无需提升权限即可运行的测试
build\x64-debug\bin\unmark_unit_tests.exe "[net_change]"   # 只运行一个标签
.\scripts\run-elevated-tests.ps1                  # 在管理员命令提示符中运行：额外包含 [admin] 用例
dotnet test src\ui\Unmark.App.Tests               # 应用测试
```

- `[admin]` 用例（ETW 会话、USN 日志读取、重启时删除、需提升权限的状态目录检查）在进程未提升权限时会报告为“已跳过”。跳过不等于通过。
- `unmark_setup_tests` 中的 `[.network]` 用例默认隐藏，需要手动运行：`unmark_setup_tests.exe "[.network]"`。
- 端到端测试会改动机器（Program Files、HKLM），只能在可随时丢弃的虚拟机上运行：使用 `scripts\e2e.ps1`，或者使用 `scripts\e2e-hyperv.ps1`，后者会为 Hyper-V 虚拟机创建检查点，并在测试结束后将其还原。

## 开发者沙盒

正式的服务需要以 LocalSystem 身份运行。为了方便开发、实时 UI 测试和截图，`x64-debug` 版本的服务提供了沙盒模式，以**你自己的用户身份**运行同一个服务宿主：

```powershell
.\scripts\dev-sandbox.ps1 -Dir D:\Temp\unmark-sandbox `
    -ScanRoot D:\Apps -RegistryRoot 'HKCU\Software\Contoso' -LeftoverRoot D:\Apps
```

- 它使用独立的状态目录（`<dir>\state`）和独立的管道（`\\.\pipe\unmark-dev-v1` 或 `unmark-dev-<suffix>`），并拒绝使用正式环境的管道和 `%ProgramData%\Unmark`。
- 客户端无需签名，但与已安装的服务一样，它只接受从受信任目录运行的客户端：构建输出目录（`build\x64-debug\bin`）以及每个 `-TrustClientDir`（绝对路径）。其他位置的客户端一律被拒绝。
- 除非命令提示符已提升权限，否则 ETW 和 USN 跟踪处于关闭状态，此时改为对 `-ScanRoot` 目录和 `-RegistryRoot` 注册表项拍摄快照来发现更改。
- 经 UAC 筛选（未提升权限）的管理员可以调用特权方法；真正的标准用户则只会得到一个只读的服务，正好可以用来测试这条路径。

可以通过 CLI 或 Debug 版本的应用与它通信。应用从 `src\ui\artifacts` 运行，不在构建输出目录中，因此启动沙盒时需要信任该目录，然后在另一个命令提示符中执行：

```powershell
.\scripts\dev-sandbox.ps1 -TrustClientDir "$PWD\src\ui\artifacts\bin\Unmark.App"

# 另一个命令提示符
build\x64-debug\bin\unmark.exe --pipe \\.\pipe\unmark-dev-v1 --no-verify-server status
$env:UNMARK_DEV_PIPE = '\\.\pipe\unmark-dev-v1'
src\ui\artifacts\bin\Unmark.App\x64\Debug\net10.0-windows10.0.22621.0\win-x64\Unmark.exe
```

只有设置了 MSBuild 属性 `UnmarkDevHarness=true` 的构建（Debug 配置的默认值）才会识别 `UNMARK_DEV_PIPE`。Release 构建中根本不包含这段代码路径。

## 桌面应用

`src/ui` 包含三个项目：
- `Unmark.Client`：管道、JSON-RPC 和 DTO，不依赖 WinUI。
- `Unmark.App`：WinUI 3 应用，基于 CommunityToolkit.Mvvm 实现 MVVM。
- `Unmark.App.Tests`：xUnit 测试。

JSON 序列化只使用源生成；基于反射的 `System.Text.Json` 已被禁用。不依赖 WinUI 的逻辑放在 `Unmark.App/Core` 中，并由单元测试覆盖。应用的内部实现、更新程序契约和管道协议详见 [src/ui/README.md](../../src/ui/README.md)。

## 添加新语言

1. 将 `src/ui/Unmark.App/Strings/en-US/Resources.resw` 复制为 `Strings/<tag>/Resources.resw`（例如 `ja-JP`）。请使用 MRT 能够与 Windows 语言匹配的 BCP-47 标记。
2. 翻译每一个 `<value>`。`{0}` 这类占位符必须原样保留；占位符缺失或多余、值为空或缺少键，都会导致资源测试失败。
3. 将该语言添加到 `AppLanguages`（`Unmark.App/Core/AppSettings.cs`）中，使其出现在设置里，并以该语言自身的名称显示。
4. 运行 `dotnet test src\ui\Unmark.App.Tests`，然后以新语言启动应用，逐一检查每个页面：较长的字符串不能被截断。

CLI 和服务日志仅提供英文。

## 版本与发布

- **单一版本号**：版本号只定义在根目录 `CMakeLists.txt` 的 `project(unmark VERSION x.y.z)` 中。原生版本资源、服务的协议握手以及应用的程序集版本均由它派生。
- **语义化版本（Semantic Versioning）**：主版本号为 0 期间，次版本号的升级可能会破坏 IPC 契约或磁盘数据格式；`src/engine/sql` 下的迁移脚本可确保现有数据仍然可用。
- **发布流程**：
  1. 更新 `CHANGELOG.md`，并在 `CMakeLists.txt`（以及 `vcpkg.json`）中升级版本号。
  2. 运行 `.\scripts\package.ps1`。它会构建 `x64-release-dev`、运行测试、发布应用，并将以下文件写入 `dist\`：
     - `unmark-<ver>-win-x64.zip`
     - `unmark-<ver>-win-x64-symbols.zip`
     - `SHA256SUMS.txt`
  3. 创建 `v<ver>` 标签并推送，然后创建 GitHub Release 并上传这三个文件。更新程序依赖这些资产的文件名。
