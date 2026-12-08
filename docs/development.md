# Development guide

**English** · [简体中文](zh-CN/development.md)

- [Toolchain](#toolchain)
- [Building](#building)
- [Tests](#tests)
- [Developer sandbox](#developer-sandbox)
- [The desktop app](#the-desktop-app)
- [Adding a language](#adding-a-language)
- [Versioning and releases](#versioning-and-releases)

## Toolchain

| Tool | Version |
| --- | --- |
| Windows | 10 1809+ or 11, x64 |
| MSVC | Visual Studio 2022 or Build Tools 2022 (C++23: `std::expected`, `std::format`) |
| CMake / Ninja | 3.28+ / any recent |
| vcpkg | manifest mode, baseline pinned in `vcpkg-configuration.json` (wil, sqlite3, nlohmann-json, spdlog, catch2) |
| .NET SDK | 10 or later (the app targets `net10.0-windows10.0.22621.0`) |

`scripts\devenv.ps1` finds Visual Studio with `vswhere` and enters its developer shell. If
`VCPKG_ROOT` isn't already set to a usable vcpkg, it falls back to the one bundled with Visual
Studio. Dot-source it once per PowerShell session.

## Building

```powershell
. .\scripts\devenv.ps1
cmake --preset x64-debug
cmake --build --preset x64-debug
```

`scripts\build.ps1 [-Preset <name>] [-NoTest] [-Clean]` wraps configure, build and test.

| Preset | `UNMARK_ALLOW_UNSIGNED_CLIENTS` | `UNMARK_DEV_HARNESS` | Use |
| --- | --- | --- | --- |
| `x64-debug` | ON | ON | Everyday development |
| `x64-release-dev` | ON | OFF | Optimized; unsigned 0.x releases |
| `x64-release` | OFF | OFF | Production with code signing |

The build treats warnings as errors and links the CRT statically (`x64-windows-static`). Every
executable gets `/guard:cf`, `/CETCOMPAT`, `/DEPENDENTLOADFLAG:0x800`, a version resource and the
Unmark icon (`assets/brand/unmark.ico`).

## Tests

```powershell
ctest --preset x64-debug                          # everything that runs without elevation
build\x64-debug\bin\unmark_unit_tests.exe "[net_change]"   # one tag
.\scripts\run-elevated-tests.ps1                  # elevated prompt: adds the [admin] cases
dotnet test src\ui\Unmark.App.Tests               # the app
```

- `[admin]` cases (ETW sessions, USN journal reads, reboot deletions, the elevated state
  directory check) report *skipped* when the process isn't elevated. A skip is not a pass.
- `[.network]` cases in `unmark_setup_tests` are hidden. Run them by hand:
  `unmark_setup_tests.exe "[.network]"`.
- End-to-end tests change the machine (Program Files, HKLM). Run them only on a disposable VM:
  `scripts\e2e.ps1`, or `scripts\e2e-hyperv.ps1`, which checkpoints a Hyper-V VM and reverts it.

## Developer sandbox

The real service needs LocalSystem. For development, live UI testing and screenshots, the
`x64-debug` service has a sandbox mode that runs the same host as **your own user**:

```powershell
.\scripts\dev-sandbox.ps1 -Dir D:\Temp\unmark-sandbox `
    -ScanRoot D:\Apps -RegistryRoot 'HKCU\Software\Contoso' -LeftoverRoot D:\Apps
```

- It has its own state folder (`<dir>\state`) and its own pipe (`\\.\pipe\unmark-dev-v1`, or
  `unmark-dev-<suffix>`). The production pipe and `%ProgramData%\Unmark` are refused.
- Clients need no signature, but like the installed service it only accepts clients that run
  from a trusted folder: the build folder (`build\x64-debug\bin`) and every `-TrustClientDir`
  (absolute paths). Anything else is rejected.
- ETW and USN tracking are off unless the prompt is elevated, so changes are found by snapshots
  of the `-ScanRoot` folders and `-RegistryRoot` keys.
- A UAC-filtered administrator may call privileged methods. A real standard user gets a
  read-only service, which is handy for testing that path too.

Talk to it with the CLI or a Debug build of the app. The app runs from `src\ui\artifacts`,
outside the build folder, so start the sandbox with that folder trusted, then use a second
prompt:

```powershell
.\scripts\dev-sandbox.ps1 -TrustClientDir "$PWD\src\ui\artifacts\bin\Unmark.App"

# second prompt
build\x64-debug\bin\unmark.exe --pipe \\.\pipe\unmark-dev-v1 --no-verify-server status
$env:UNMARK_DEV_PIPE = '\\.\pipe\unmark-dev-v1'
src\ui\artifacts\bin\Unmark.App\x64\Debug\net10.0-windows10.0.22621.0\win-x64\Unmark.exe
```

`UNMARK_DEV_PIPE` is honoured only by builds with the MSBuild property `UnmarkDevHarness=true`
(the default for Debug). Release builds don't contain that code path at all.

## The desktop app

`src/ui` holds three projects:
- `Unmark.Client`: pipe, JSON-RPC and DTOs, with no WinUI dependency.
- `Unmark.App`: the WinUI 3 app, MVVM with CommunityToolkit.Mvvm.
- `Unmark.App.Tests`: xUnit tests.

JSON uses source generation only; reflection-based `System.Text.Json` is disabled.
Logic that doesn't need WinUI lives in `Unmark.App/Core` and is unit-tested. See
[src/ui/README.md](../src/ui/README.md) for the app's internals, the updater contract and the
pipe protocol.

## Adding a language

1. Copy `src/ui/Unmark.App/Strings/en-US/Resources.resw` to `Strings/<tag>/Resources.resw`
   (for example `ja-JP`). Use a BCP-47 tag that MRT can match to Windows languages.
2. Translate every `<value>`. Keep `{0}`-style placeholders exactly; the resource tests fail on
   a missing or extra placeholder, an empty value or a missing key.
3. Add the language to `AppLanguages` (`Unmark.App/Core/AppSettings.cs`) so it appears in
   Settings, named in its own language.
4. Run `dotnet test src\ui\Unmark.App.Tests`, then launch the app with the new language and walk
   through every page: longer strings must not clip.

The CLI and the service log are English only.

## Versioning and releases

- **One version number.** The root `CMakeLists.txt` `project(unmark VERSION x.y.z)` is the
  only place it lives. The native version resources, the service's protocol handshake and the
  app's assembly version all derive from it.
- **Semantic Versioning.** While the major version is 0, minor versions may break the IPC
  contract or the on-disk format; migrations under `src/engine/sql` keep existing data usable.
- **Releasing**:
  1. Update `CHANGELOG.md` and bump the version in `CMakeLists.txt` (and `vcpkg.json`).
  2. Run `.\scripts\package.ps1`. It builds `x64-release-dev`, runs the tests, publishes the
     app, and writes into `dist\`:
     - `unmark-<ver>-win-x64.zip`
     - `unmark-<ver>-win-x64-symbols.zip`
     - `SHA256SUMS.txt`
  3. Tag `v<ver>`, push the tag, and create a GitHub release with those three files. The updater
     relies on the asset names.
