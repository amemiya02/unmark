<div align="center">

<img src="assets/brand/unmark-logo.svg" alt="Unmark 标志" width="128" height="128">

# Unmark

**如实记录安装程序的每一处改动，卸载时精确移除，任何内容一键还原。**

一款无需内核驱动的 Windows 10/11 安装跟踪与彻底卸载工具。

[![Release](https://img.shields.io/github/v/release/amemiya02/unmark?include_prereleases&sort=semver&label=release)](https://github.com/amemiya02/unmark/releases)
[![CI](https://github.com/amemiya02/unmark/actions/workflows/ci.yml/badge.svg)](https://github.com/amemiya02/unmark/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/github/license/amemiya02/unmark)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-0078D6?logo=windows)](#系统要求)
[![C++23](https://img.shields.io/badge/C%2B%2B-23-00599C?logo=cplusplus)](src/engine)
[![.NET 10](https://img.shields.io/badge/.NET-10-512BD4?logo=dotnet)](src/ui)
[![Downloads](https://img.shields.io/github/downloads/amemiya02/unmark/total)](https://github.com/amemiya02/unmark/releases)

[English](README.md) · **简体中文**

<img src="docs/images/zh-CN/uninstall-plan.png" alt="在 Unmark 中检查卸载计划" width="860">

</div>

---

大多数卸载工具要么完全依赖官方卸载程序，结果留下一堆文件、注册表项和计划任务；要么按名称在磁盘上搜寻“残留项”，删得对不对全凭运气。Unmark 则在安装过程中全程跟踪：安装程序改动的每一个文件、注册表值、服务、计划任务、防火墙规则、证书和环境变量，连同改动前的原样，都会被记录下来。卸载时，Unmark 只移除这些记录在案的内容，并把被改动的值恢复原状。所有被移除的内容都会先进入加密的隔离区，万一删错，一键即可撤销。

## 目录

- [功能特性](#功能特性)
- [界面截图](#界面截图)
- [安装](#安装)
- [快速上手](#快速上手)
- [工作原理](#工作原理)
- [安全模型](#安全模型)
- [更新](#更新)
- [配置](#配置)
- [从源码构建](#从源码构建)
- [项目结构](#项目结构)
- [已知限制](#已知限制)
- [参与贡献](#参与贡献) · [安全问题](#报告安全漏洞) · [许可证](#许可证)

## 功能特性

- **全程跟踪安装过程**：综合利用 ETW 进程跟踪（覆盖安装程序及其所有子进程）、NTFS USN 日志，以及注册表和系统配置的安装前后快照。不用内核驱动，不注入 DLL，不挂钩 API。
- **准确判断归属**：每项更改要么归属到安装程序的进程树，要么与对应产品关联，再按高、中、低评定置信度，并过滤掉已知的系统干扰项。低置信度的项未经你明确确认，绝不会被删除。
- **五阶段卸载**：官方卸载程序 → 停止服务并解除文件占用 → 精确移除记录在案的内容 → 将仍被占用的文件安排在下次重启时删除 → 扫描运行时残留项。在改动任何内容之前，你都会先审阅一份卸载计划。
- **先隔离，再删除**：每个文件、注册表项和值在删除前都会先归档（AES-256-GCM 加密，密钥受 DPAPI 保护），保留 14–30 天；整个卸载任务可以一键按相反顺序还原。
- **绝不盲目覆盖注册表**：被安装程序修改过的值会恢复为原先的确切数据，而且仅在该值仍是安装程序写入的内容时才恢复。`PATH` 这类值按条目逐个编辑，其他程序添加的条目不受影响。
- **从设计上加固**：LocalSystem 服务只通过访问严格受限的命名管道通信，并校验每个客户端；重分析点防护（Reparse Point Guard）可抵御目录联接攻击；审计日志采用哈希链，任何篡改都可被检测到。桌面应用本身从不以管理员身份运行。
- **桌面应用与命令行**：WinUI 3 应用支持浅色/深色主题、键盘操作和屏幕阅读器；另有 `unmark.exe`，适合编写脚本或在无界面的测试机上使用。
- **支持英文和简体中文**：应用默认跟随 Windows 显示语言，也可以在设置中手动选择。
- **安全地自我更新**：从 GitHub Releases 检查新版本，在暂存目录完成校验后通过临时备份原子替换 `%ProgramFiles%\Unmark\`，切换服务并清理备份；如果新服务无法启动，则自动回滚。

## 界面截图

<table>
  <tr>
    <td width="50%"><img src="docs/images/zh-CN/dashboard.png" alt="概览"><br><sub><b>概览</b>：服务状态和快捷操作</sub></td>
    <td width="50%"><img src="docs/images/zh-CN/installs.png" alt="已跟踪的安装"><br><sub><b>安装记录</b>：Unmark 跟踪过的所有安装</sub></td>
  </tr>
  <tr>
    <td><img src="docs/images/zh-CN/details.png" alt="安装详细信息"><br><sub><b>详细信息</b>：每个文件、注册表项和系统更改，以及各自的置信度</sub></td>
    <td><img src="docs/images/zh-CN/uninstall-confirm.png" alt="卸载确认"><br><sub><b>绝不静默破坏</b>：开始之前，先列出所有无法还原的内容</sub></td>
  </tr>
  <tr>
    <td><img src="docs/images/zh-CN/quarantine.png" alt="隔离区"><br><sub><b>隔离区</b>：还原单个项或整个卸载任务</sub></td>
    <td><img src="docs/images/zh-CN/activity.png" alt="活动记录"><br><sub><b>活动记录</b>：可检测篡改的审计日志</sub></td>
  </tr>
</table>

<sub>截图中的演示程序（Contoso、Fabrikam、Litware、Northwind）均为虚构，但它们的安装、跟踪和移除都是由真实的 Unmark 构建完成的。</sub>

## 安装

### 系统要求

- Windows 10 版本 1809 或更高版本，或 Windows 11；仅支持 x64。
- 安装时需要管理员账户。日常使用应用无需提升权限。
- 无需安装其他组件：应用自带 .NET 和 Windows App SDK 运行时。

### 安装步骤

1. 从[最新发布版本](https://github.com/amemiya02/unmark/releases/latest)下载 `unmark-<version>-win-x64.zip` 和 `SHA256SUMS.txt`。
2. 可选，但建议执行：校验下载的文件。
   ```powershell
   (Get-FileHash .\unmark-0.1.3-win-x64.zip -Algorithm SHA256).Hash.ToLower()
   # 与 SHA256SUMS.txt 中该 zip 对应的那一行比对
   ```
3. 解压 zip，运行 **`unmark-setup.exe`**，并在管理员权限提示中确认。

安装程序会将 Unmark 安装到 `%ProgramFiles%\Unmark\`，注册并启动 `UnmarkSvc` 服务，在“开始”菜单中添加快捷方式，并在**设置 → 应用**中添加条目。如果是正常启动（例如双击运行），安装完成后它会以非管理员身份打开 Unmark。

> [!NOTE]
> 0.1.3 版本尚**未进行代码签名**，因此 SmartScreen 可能会提示发布者未知（点击**更多信息 → 仍要运行**即可）。在发布版本签名之前，服务信任客户端的依据是它的安装位置（一个仅管理员可写的目录），而不是签名。参见[已知限制](#已知限制)。

### 卸载 Unmark

通过**设置 → 应用 → Unmark → 卸载**进行卸载，或在安装目录中运行 `unmark-setup.exe uninstall`。位于 `%ProgramData%\Unmark` 的隔离区和审计日志会被保留。如需一并删除，请加上 `--purge-data`，届时需要手动输入确认文本。

## 快速上手

**桌面应用**

1. **跟踪新安装** → 选择安装程序 → **开始跟踪并启动安装程序**。Unmark 会跟踪安装程序及其启动的每个进程。照常完成安装向导，关闭它打开的所有程序，然后点击**完成跟踪**。
2. **安装记录**列出所有已跟踪的安装。打开其中一项，即可查看它的文件、注册表、系统对象和进程。被排除的项（系统干扰项）只需打开“显示已排除的项”开关即可显示。
3. 点击**卸载…**，Unmark 会生成一份卸载计划。高置信度的项已预先勾选；需要你确认的项默认不勾选。检查无误后开始卸载，并按需处理“文件被占用”提示。
4. **隔离区**可以还原单个项，也可以还原整个卸载任务。**活动记录**显示审计日志。

**命令行**

`unmark.exe` 与服务位于同一目录：`%ProgramFiles%\Unmark\`。它不在 `PATH` 中，请使用完整路径调用，或自行将该目录添加到 `PATH`。

```powershell
unmark status                                   # 服务、协议、审计链状态
unmark run .\VendorSetup.exe -- /S              # 跟踪一次完整安装（安装程序参数写在 -- 之后）
unmark list                                     # 已跟踪的安装
unmark show 12                                  # 查看单个安装的摘要和统计
unmark artifacts 12 --category registry         # 查看它的注册表更改（加 --all 包括已排除的项）
unmark remove 12                                # 生成计划 → 审阅 → 卸载
unmark quarantine restore --run 7               # 撤销一次卸载
unmark audit --verify                           # 校验审计链
```

运行 `unmark --help` 可查看全部命令。加上 `--json` 会输出原始结果，便于脚本处理。

## 工作原理

```mermaid
flowchart LR
    subgraph user["用户会话（从不提升权限）"]
        app["Unmark.exe<br/>WinUI 3 应用"]
        cli["unmark.exe<br/>命令行"]
    end
    subgraph svc["unmark-service.exe (LocalSystem)"]
        pipe["加固的管道服务器<br/>客户端校验 · 分通道处理 · 资源配额"]
        core["调度器 + 授权"]
        engine["unmark_engine (C++23)"]
    end
    app -- "JSON-RPC 2.0<br/>\\.\pipe\unmark-service-v1" --> pipe
    cli -- "JSON-RPC 2.0" --> pipe
    pipe --> core --> engine
    engine --> etw["ETW 私有会话<br/>进程树"]
    engine --> usn["USN 日志<br/>+ 快照"]
    engine --> db[("SQLite (WAL)<br/>会话 · 安装痕迹 · 审计")]
    engine --> vault[("隔离库<br/>AES-256-GCM + DPAPI")]
```

**跟踪**：每个跟踪会话都会启动一个私有的 ETW 实时会话（启用内核的进程、文件和注册表提供程序），读取所有固定 NTFS 卷的 USN 日志，并为注册表和系统配置（服务、计划任务、防火墙规则、证书、WMI 订阅、环境变量）拍摄安装前后的快照。随后的协调（reconcile）阶段把这些数据归并为“净变更”：安装期间先创建、后删除的文件，等于没有任何变化。最后，再将每项更改归属到安装程序的进程树。

**卸载**分为五个阶段：

| 阶段 | 具体操作 |
| --- | --- |
| 1. 官方卸载程序 | 在作业对象中运行已注册的卸载命令。只要卸载程序本身、它的任一参数或任一上级目录可被用户写入，就绝不会以 SYSTEM 身份运行它。 |
| 2. 服务与文件占用 | 停止该安装创建的服务。由重启管理器（Restart Manager）找出占用文件的进程，再由你决定：关闭应用、重启资源管理器、跳过、安排在重启时删除，或者取消。 |
| 3. 按清单清理 | 精确移除记录在案的内容，全程经过重分析点防护，并且先隔离、再删除。共享组件（SharedDLLs、运行库）会被保留，被修改的值会恢复为原先的数据。 |
| 4. 重启时清理 | 仍被占用的文件通过 `MOVEFILE_DELAY_UNTIL_REBOOT` 安排在重启时删除，且仅限于标准用户无法重定向的路径。 |
| 5. 残留项扫描 | 以启发式方法扫描程序在运行时生成的数据，并按高、中、低评定置信度。未经你审阅，不会删除任何内容。 |

## 安全模型

Unmark 以 LocalSystem 身份运行，而它的本职工作就是删除东西，因此从设计之初就要求：即使机器上潜伏着恶意用户或恶意程序，也能安全使用。完整的安全不变量及其设计理由见 [docs/zh-CN/security.md](docs/zh-CN/security.md)。简要概括如下：

1. **不用驱动，不注入，不挂钩**：只使用有文档记录的 ETW 提供程序、USN 日志和快照。
2. **加固的命名管道**：显式 DACL 拒绝网络登录和匿名登录，低于中等完整性级别的进程无权访问。远程客户端一律拒绝；借助首实例（first-instance）标志，一旦管道名被抢占，服务就会拒绝启动。
3. **客户端校验**：服务先通过 PID 和令牌识别调用方，再检查其映像路径是否位于本地、仅管理员可写的安装目录中，最后校验其 Authenticode 签名者。反过来，客户端在发送任何数据之前，也会校验服务的身份（SCM 报告的 PID 以及 LocalSystem 账户）。
4. **授权**：任何更改都需要管理员身份。标准用户只能以只读方式访问自己的安装记录。
5. **重分析点防护**：绝不跟随链接。删除操作基于句柄，并校验最终路径；服务进程还会强制执行重定向信任策略。
6. **绝不静默破坏**：自安装以来被修改过的内容一律跳过，除非你明确确认；执行时还会再次检查。
7. **绝不盲目覆盖注册表**：只有当值仍是安装程序写入的内容时，才会恢复原先的数据。`PATH` 这类值按条目逐个编辑。
8. **先隔离，再删除**：每个破坏性步骤在执行前，都会先归档其操作目标。
9. **可检测篡改的审计日志**：日志采用哈希链并以 HMAC 密钥保护，链头锚定在 HKLM 中，因此截断可被发现。检测到的违规在重启后依然保留。

## 更新

应用会在启动几秒后检查 [GitHub Releases](https://github.com/amemiya02/unmark/releases)，每天最多一次。你也可以在设置中点击**检查更新**手动检查，或在那里关闭自动检查。检查请求除了一个通用的 `User-Agent`（`Unmark/<version>`）之外，不会发送任何信息。

点击**更新并重启**会请求管理员权限，随后已安装的 `unmark-setup.exe` 将依次：
1. 通过 HTTPS 下载发布包（TLS 证书链必须终止于本机受信任的根证书）；
2. 根据 `SHA256SUMS.txt` 校验发布包；
3. 将其解压到仅限管理员访问的目录并进行验证：不含链接、文件符合预期、版本号一致，并且（在发布版本签名之后）签名者相同；
4. 通过临时备份原子替换 `%ProgramFiles%\Unmark\`，将服务切换到新版本（如果新服务无法启动则自动回滚），清理备份并重新打开应用。

管理员也可以手动执行同样的步骤：

```powershell
unmark-setup check                  # 退出码 10 表示有可用更新
unmark-setup update                 # 更新到最新版本
unmark-setup update --version 0.2.0
```

## 配置

计算机策略位于 `HKLM\SOFTWARE\Unmark\Policy`：

| 值 | 类型 | 含义 |
| --- | --- | --- |
| `PrivilegedClients` | REG_SZ | `administrators`（默认：Administrators 组成员可以在未提升权限的应用中执行卸载）或 `elevated`（要求客户端以管理员身份运行） |
| `RetentionDays` | REG_DWORD | 隔离区保留天数，14–30 天（默认 21 天） |
| `TrustedClientDirectories` | REG_MULTI_SZ | 额外允许客户端从中运行的、仅管理员可写的目录 |
| `DisableUpdateCheck` | REG_DWORD | `1` 表示应用从不连接 GitHub；`unmark-setup check` 会拒绝执行（退出代码 11），`update` 必须显式指定 `--version` |
| `RequireSignedClients` | REG_DWORD | 仅适用于允许未签名客户端的版本（未签名的 0.x 正式版、`x64-debug`）：`1` 表示要求客户端由服务自身的签名者签名。只有在二进制文件签名后才有意义；`x64-release` 版本始终强制要求 |

状态数据保存在 `%ProgramData%\Unmark` 中，只有 SYSTEM 和 Administrators 可以访问：数据库和审计密钥（`db\`）、隔离库（`vault\`）、滚动的 JSON 日志（`logs\`）以及崩溃时的小型转储文件（`dumps\`）。应用自身的设置和日志位于 `%LOCALAPPDATA%\Unmark`。

## 从源码构建

环境要求：
- Windows 10/11，以及 Visual Studio 2022 或其生成工具（Build Tools），需包含支持 C++23 的 MSVC
- CMake 3.28+、Ninja，以及 [vcpkg](https://vcpkg.io)（清单模式）
- .NET SDK 10 或更高版本（用于构建应用）

```powershell
. .\scripts\devenv.ps1                       # 进入 MSVC 开发者 Shell（并找到 vcpkg）
.\scripts\build.ps1                          # x64-debug：配置、构建并运行测试
dotnet build src\ui\Unmark.sln -c Release -p:Platform=x64
dotnet test  src\ui\Unmark.App.Tests
.\scripts\package.ps1                        # 在 dist\ 中生成发布 zip、符号包和 SHA256SUMS.txt
```

| 预设 | 用途 |
| --- | --- |
| `x64-debug` | 开发：允许未签名的客户端，并编译进开发者沙盒 |
| `x64-release-dev` | 优化构建，允许未签名的客户端；用于未签名的 0.x 发布版本 |
| `x64-release` | 正式发布：客户端必须与服务由同一签名者签名 |

所有警告均视为错误。二进制文件静态链接 CRT，并使用 `/guard:cf`、`/CETCOMPAT` 和 `/DEPENDENTLOADFLAG:0x800` 构建。

**测试**

| 可执行文件 | 覆盖范围 |
| --- | --- |
| `unmark_unit_tests` | 纯逻辑：路径、净变更、干扰项规则、SQLite、审计链、分帧、JSON-RPC、AEAD、ETW 解码 |
| `unmark_integration_tests` | 文件系统和注册表沙盒：快照、跟踪、隔离库、安全删除、完整的卸载流水线 |
| `unmark_service_tests` | 在进程内运行真实的管道服务器：管道名抢占、客户端拒绝、协议滥用、授权，以及通过管道完成“跟踪 → 计划 → 卸载 → 还原”全流程 |
| `unmark_setup_tests` | 安装程序和更新程序：版本、校验和、Release JSON、重定向、安装包验证，以及基于模拟操作系统层的安装、更新和回滚 |
| `Unmark.App.Tests` | 应用的客户端层、更新检查器、设置，以及各语言资源的完整性 |

带 `[admin]` 标签的用例（ETW 会话、USN 日志读取、重启时删除、需提升权限的状态目录检查）在普通命令提示符下会被跳过，请在以管理员身份运行的 PowerShell 中通过 `.\scripts\run-elevated-tests.ps1` 运行。端到端测试需要在可随时丢弃的机器上运行：使用 `.\scripts\e2e.ps1`，或者使用 `.\scripts\e2e-hyperv.ps1`，后者会先为 Hyper-V 虚拟机创建检查点，测试结束后再将其还原。

**开发者沙盒**：`.\scripts\dev-sandbox.ps1` 以你自己的用户身份运行真实的服务宿主，使用独立的管道和状态数据，不安装任何东西。设置 `UNMARK_DEV_PIPE` 后，Debug 版本的应用会连接到该沙盒。上面的截图就是这样制作的。详见 [docs/zh-CN/development.md](docs/zh-CN/development.md)。

## 项目结构

| 路径 | 内容 |
| --- | --- |
| `src/engine` | 引擎库：`core`、`crypto`、`fs`、`etw`、`snapshot`、`track`、`reconcile`、`vault`、`uninstall`、`persist`、`ipc`、`diag` |
| `src/service` | `unmark-service.exe`：管道服务器、客户端身份识别、调度器、服务宿主、开发者沙盒 |
| `src/cli` | `unmark.exe`：与服务通信，或通过 `--local` 在进程内直接运行引擎 |
| `src/setup` | `unmark-setup.exe`：安装程序、更新程序和卸载程序 |
| `src/ui` | WinUI 3 应用（.NET 10，未打包，从不提升权限）。参见 [src/ui/README.md](src/ui/README.md) |
| `schemas/ipc` | IPC 契约（JSON Schema）：23 个方法、4 种通知 |
| `tests` | 基于 Catch2 的单元测试、集成测试、服务测试和安装程序测试，以及端到端测试用的示例安装程序 |
| `scripts` | 开发者 Shell、构建、打包、沙盒、提权测试、端到端测试 |
| `docs` | 安全模型与开发指南（英文和简体中文）；截图 |

## 已知限制

- **0.x 版本未签名**：管道暂时无法固定签名者，因此只能按安装位置（仅管理员可写的目录）信任客户端。更新时，随发布版本公布的 SHA-256 是完整性的信任锚：它能防范传输过程中的损坏和篡改，但无法防范发布版本本身遭到入侵。签名版本发布后，这两个缺口都将被补上。
- **同用户句柄复制**：与合法客户端以同一用户身份运行的恶意进程，可以复制该客户端的管道句柄。这是 Windows 上调用方校验的固有局限。不过，特权方法本来就要求管理员身份。
- **免 UAC 管理**：默认的 `PrivilegedClients=administrators` 允许管理员在未提升权限的应用中直接卸载，不弹出 UAC 提示。这是有意为之：UAC 并不是安全边界，而且服务只接受来自安装目录的合法客户端。如需要求客户端以管理员身份运行，请将其设置为 `elevated`。
- **重启时删除**由会话管理器（Session Manager）按名称执行。Unmark 拒绝在任何可能被标准用户重定向的路径上安排此类删除，但安排之后发生的事情不在它的控制范围之内。
- **一次只做一件事**：同一时间只能跟踪一个安装，跟踪和卸载也互斥，以确保每次捕获的数据都干净。未结束的跟踪会话会在 24 小时后自动取消。
- **服务返回的消息**（例如跟踪排除原因）如果应用无法识别，则以英文显示。
- **0.1.x 中需要提升权限的路径**：ETW 进程跟踪、USN 日志读取和重启时删除尚未通过自动化测试（见 [CHANGELOG](CHANGELOG.md#known-issues)）。

## 参与贡献

欢迎提交 Bug 报告、想法和拉取请求。动手之前，请先阅读 [CONTRIBUTING.md](CONTRIBUTING.md)：其中介绍了构建方法、测试套件、代码风格，以及每项改动都必须遵守的安全不变量。版本变更记录见 [CHANGELOG.md](CHANGELOG.md)。

## 报告安全漏洞

请不要通过公开 Issue 报告安全问题，而应按照 [SECURITY.md](SECURITY.md) 中的说明私下报告。

## 许可证

Unmark 基于 [MIT 许可证](LICENSE)发布。第三方组件及其许可证列于 [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt) 中。应用中附带的 Windows App SDK 二进制文件受该文件所附的 Microsoft 软件许可条款约束。
