<div align="center">

<img src="assets/brand/unmark-logo.svg" alt="Unmark logo" width="128" height="128">

# Unmark

**Record what an installer really changes. Remove exactly that. Restore anything with one click.**

A driverless install tracker and clean uninstaller for Windows 10 and 11.

[![Release](https://img.shields.io/github/v/release/amemiya02/unmark?include_prereleases&sort=semver&label=release)](https://github.com/amemiya02/unmark/releases)
[![CI](https://github.com/amemiya02/unmark/actions/workflows/ci.yml/badge.svg)](https://github.com/amemiya02/unmark/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/github/license/amemiya02/unmark)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-0078D6?logo=windows)](#requirements)
[![C++23](https://img.shields.io/badge/C%2B%2B-23-00599C?logo=cplusplus)](src/engine)
[![.NET 10](https://img.shields.io/badge/.NET-10-512BD4?logo=dotnet)](src/ui)
[![Downloads](https://img.shields.io/github/downloads/amemiya02/unmark/total)](https://github.com/amemiya02/unmark/releases)

**English** · [简体中文](README.zh-CN.md)

<img src="docs/images/en/uninstall-plan.png" alt="Unmark reviewing an uninstall plan" width="860">

</div>

---

Most uninstallers either trust the vendor's uninstaller, which leaves files, registry keys and
scheduled tasks behind, or scan the disk for "leftovers" by name and hope. Unmark watches the
install as it happens: it records every file, registry value, service, scheduled task, firewall
rule, certificate and environment change the installer makes, together with what was there
before. When you uninstall, it removes exactly that set and puts back the old values. Anything
it removes goes into an encrypted quarantine first, so a mistake costs one click to undo.

## Contents

- [Features](#features)
- [Screenshots](#screenshots)
- [Install](#install)
- [Quick start](#quick-start)
- [How it works](#how-it-works)
- [Security model](#security-model)
- [Updates](#updates)
- [Configuration](#configuration)
- [Build from source](#build-from-source)
- [Project layout](#project-layout)
- [Known limitations](#known-limitations)
- [Contributing](#contributing) · [Security](#reporting-a-vulnerability) · [License](#license)

## Features

- **Tracks installs as they happen.** ETW process tracing (the installer and every child
  process), the NTFS USN journal and before/after snapshots of the registry and system
  configuration. No kernel driver, no DLL injection, no API hooking.
- **Knows what belongs to the install.** Every change is attributed to the installer's process
  tree or correlated with the product, scored high/medium/low, and filtered against known
  system noise. Low-confidence items are never removed without your explicit confirmation.
- **A 5-stage uninstaller.** Vendor uninstaller → stop services and resolve file locks →
  remove exactly what was recorded → schedule what is still locked for the next reboot → scan
  for runtime leftovers. You review a plan before anything is touched.
- **Quarantine first.** Every file, key and value is archived (AES-256-GCM, DPAPI-protected
  key) before it is deleted, kept for 14–30 days, and a whole uninstall restores in reverse order
  with one click.
- **No blind registry overwrites.** Values the installer changed get their exact previous data
  back, and only while they still hold what the installer wrote. PATH-like values are edited
  token by token, so other programs' entries survive.
- **Hardened by design.** A LocalSystem service with a locked-down named pipe, verified clients,
  a Reparse Point Guard against junction tricks, and a hash-chained, tamper-evident audit log.
  The desktop app itself never runs elevated.
- **Desktop app and CLI.** A WinUI 3 app with light/dark theme, keyboard and screen reader
  support, plus `unmark.exe` for scripting and headless test machines.
- **English and Simplified Chinese.** The app follows your Windows language, or pick one in
  Settings.
- **Updates itself safely.** It checks GitHub Releases, verifies the new package in a staging
  folder, atomically swaps `%ProgramFiles%\Unmark\` with a temporary backup, switches the
  service over, and rolls back if the new service doesn't start.

## Screenshots

<table>
  <tr>
    <td width="50%"><img src="docs/images/en/dashboard.png" alt="Dashboard"><br><sub><b>Dashboard</b>: service status and quick actions</sub></td>
    <td width="50%"><img src="docs/images/en/installs.png" alt="Tracked installs"><br><sub><b>Installs</b>: everything Unmark has tracked</sub></td>
  </tr>
  <tr>
    <td><img src="docs/images/en/details.png" alt="Install details"><br><sub><b>Details</b>: every file, key and system change, with confidence</sub></td>
    <td><img src="docs/images/en/uninstall-confirm.png" alt="Uninstall confirmation"><br><sub><b>No silent destruction</b>: what can't be restored is listed before you start</sub></td>
  </tr>
  <tr>
    <td><img src="docs/images/en/quarantine.png" alt="Quarantine"><br><sub><b>Quarantine</b>: restore single items or a whole uninstall</sub></td>
    <td><img src="docs/images/en/activity.png" alt="Activity log"><br><sub><b>Activity</b>: the tamper-evident audit log</sub></td>
  </tr>
</table>

<sub>The screenshots show fictional demo programs (Contoso, Fabrikam, Litware, Northwind). They
were installed, tracked and removed by a real Unmark build.</sub>

## Install

### Requirements

- Windows 10 version 1809 or later, or Windows 11. x64 only.
- An administrator account to install. Day-to-day use of the app doesn't need elevation.
- Nothing else: the app ships its own .NET and Windows App SDK runtime.

### Steps

1. Download `unmark-<version>-win-x64.zip` and `SHA256SUMS.txt` from the
   [latest release](https://github.com/amemiya02/unmark/releases/latest).
2. Optional but recommended: check the download.
   ```powershell
   (Get-FileHash .\unmark-0.1.2-win-x64.zip -Algorithm SHA256).Hash.ToLower()
   # compare with the line for the zip in SHA256SUMS.txt
   ```
3. Extract the zip and run **`unmark-setup.exe`**. Accept the administrator prompt.

Setup installs into `%ProgramFiles%\Unmark\`, registers and starts the
`UnmarkSvc` service, and adds a Start menu shortcut and an entry in **Settings → Apps**.
When you start it normally (for example by double-clicking), it then opens Unmark for you, never elevated.

> [!NOTE]
> Release 0.1.2 is **not code-signed** yet, so SmartScreen may warn that the publisher is
> unknown (**More info → Run anyway**). Until releases are signed, the service trusts a client
> because of where it is installed (an administrator-only folder), not because of a signature. See
> [Known limitations](#known-limitations).

### Uninstall

Use **Settings → Apps → Unmark → Uninstall**, or run `unmark-setup.exe uninstall` from the
install folder. Your quarantine and audit log in `%ProgramData%\Unmark` are kept. Add
`--purge-data` to delete them too; you'll be asked to type a confirmation.

## Quick start

**Desktop app**

1. **Track new install** → choose the installer → **Start tracking and launch installer**.
   Unmark follows the installer and every process it starts. Complete the setup wizard as usual,
   close anything it opened, then press **Finish tracking**.
2. **Installs** lists every tracked install. Open one to see its files, registry, system objects
   and processes. Excluded items (system noise) can be shown with one switch.
3. **Uninstall…** builds a plan. Pre-ticked items have high confidence; items that need your
   confirmation are unticked. Review, start, and answer any "file in use" prompt.
4. **Quarantine** restores single items or a whole uninstall run. **Activity** shows the audit log.

**Command line**

`unmark.exe` lives next to the service in `%ProgramFiles%\Unmark\`. It isn't on
`PATH`, so call it with its full path or add the folder yourself.

```powershell
unmark status                                   # service, protocol, audit chain
unmark run .\VendorSetup.exe -- /S              # track a whole install (installer args after --)
unmark list                                     # tracked installs
unmark show 12                                  # one install: summary and counts
unmark artifacts 12 --category registry         # its registry changes (--all adds excluded ones)
unmark remove 12                                # plan → review → uninstall
unmark quarantine restore --run 7               # undo an uninstall
unmark audit --verify                           # check the audit chain
```

Run `unmark --help` for every command. `--json` prints raw results, for scripts.

## How it works

```mermaid
flowchart LR
    subgraph user["User session (never elevated)"]
        app["Unmark.exe<br/>WinUI 3 app"]
        cli["unmark.exe<br/>CLI"]
    end
    subgraph svc["unmark-service.exe (LocalSystem)"]
        pipe["Hardened pipe server<br/>client verification · lanes · budgets"]
        core["Dispatcher + authorization"]
        engine["unmark_engine (C++23)"]
    end
    app -- "JSON-RPC 2.0<br/>\\.\pipe\unmark-service-v1" --> pipe
    cli -- "JSON-RPC 2.0" --> pipe
    pipe --> core --> engine
    engine --> etw["ETW private session<br/>process tree"]
    engine --> usn["USN journal<br/>+ snapshots"]
    engine --> db[("SQLite (WAL)<br/>sessions · artifacts · audit")]
    engine --> vault[("Quarantine vault<br/>AES-256-GCM + DPAPI")]
```

**Tracking.** A tracking session starts a private ETW real-time session (the kernel process,
file and registry providers), reads the USN journal of every fixed NTFS volume, and takes
before/after snapshots of the registry and system configuration (services, scheduled tasks,
firewall rules, certificates, WMI subscriptions, environment). The reconcile stage turns all of
that into a *net change*: a file created and then deleted during the install is no change at
all. It then attributes each change to the installer's process tree.

**Uninstalling.** The five stages:

| Stage | What happens |
| --- | --- |
| 1. Vendor uninstaller | Runs the registered uninstall command in a job object. It is never run as SYSTEM if the binary, any of its arguments or any parent folder is user-writable. |
| 2. Services and locks | Stops the install's services. Restart Manager finds locking processes; you choose: close the app, restart Explorer, skip, schedule for reboot, or cancel. |
| 3. Manifest cleanup | Removes exactly what was recorded, through the Reparse Point Guard, quarantine first. Shared components (SharedDLLs, runtimes) are kept, and changed values get their previous data back. |
| 4. Reboot cleanup | Files that are still locked are scheduled with `MOVEFILE_DELAY_UNTIL_REBOOT`, and only on paths no standard user can redirect. |
| 5. Leftover scan | A heuristic scan for data the program created at runtime, scored high/medium/low. Nothing is removed without your review. |

## Security model

Unmark runs as LocalSystem and deletes things for a living, so it is built to be safe to point
at a hostile machine. The full list of invariants and the reasons behind them is in
[docs/security.md](docs/security.md). In short:

1. **No drivers, no injection, no hooks.** Only documented ETW providers, the USN journal and snapshots.
2. **A hardened pipe.** An explicit DACL denies network and anonymous logons, and processes
   below Medium integrity get no access. Remote clients are rejected, and the first-instance
   flag means a squatted pipe name stops the service from starting.
3. **Verified clients.** The service identifies each caller by PID and token, then checks its
   image path on a local, admin-only install folder, then its Authenticode signer. Clients
   verify the service in turn (SCM PID and LocalSystem) before sending a byte.
4. **Authorization.** Changes need an administrator. Standard users get read-only access to
   their own installs only.
5. **Reparse Point Guard.** Links are never followed. Deletion is handle-based with
   final-path verification, and the service process enforces redirection trust.
6. **No silent destruction.** Anything modified since the install is skipped unless you
   confirm it, and that is re-checked at execution time.
7. **No blind registry overwrites.** Previous data is restored only while the value is still
   what the installer wrote. PATH-like values are edited token by token.
8. **Quarantine first.** Every destructive step archives its target before acting.
9. **Tamper-evident audit log.** It is hash-chained and HMAC-keyed, and anchored in HKLM so
   truncation is detectable. Violations are sticky across restarts.

## Updates

The app checks [GitHub Releases](https://github.com/amemiya02/unmark/releases) a few seconds
after start, at most once a day. You can also click **Check for updates** in Settings, and
turn automatic checks off there. The request sends nothing but a generic `User-Agent`
(`Unmark/<version>`).

**Update and restart** asks for administrator rights. The installed `unmark-setup.exe` then:
1. downloads the release over HTTPS (TLS chains must end in a machine-trusted root);
2. checks it against `SHA256SUMS.txt`;
3. extracts it into an admin-only folder and validates it: no links, the expected files, a
   matching version and, once releases are signed, the same signer;
4. swaps `%ProgramFiles%\Unmark\` atomically using a temporary backup, switches the service to
   the new version (rolling back if it doesn't start), cleans up the backup and reopens the
   app.

Administrators can run the same steps by hand:

```powershell
unmark-setup check                  # exit code 10 = update available
unmark-setup update                 # latest release
unmark-setup update --version 0.2.0
```

## Configuration

Machine policy lives in `HKLM\SOFTWARE\Unmark\Policy`:

| Value | Type | Meaning |
| --- | --- | --- |
| `PrivilegedClients` | REG_SZ | `administrators` (default: members of Administrators may uninstall from the non-elevated app) or `elevated` (an elevated client is required) |
| `RetentionDays` | REG_DWORD | Quarantine retention, 14–30 days (default 21) |
| `TrustedClientDirectories` | REG_MULTI_SZ | Extra admin-only folders that clients may run from |
| `DisableUpdateCheck` | REG_DWORD | `1` = the app never contacts GitHub; `unmark-setup check` refuses (exit code 11) and `update` needs an explicit `--version` |
| `RequireSignedClients` | REG_DWORD | Only for builds that allow unsigned clients (the unsigned 0.x releases, `x64-debug`): `1` requires clients signed by the service's own signer. Only useful once the binaries are signed; `x64-release` builds always require it |

State lives in `%ProgramData%\Unmark`, which only SYSTEM and Administrators can access: the
database and audit key (`db\`), the quarantine vault (`vault\`), rotating JSON logs (`logs\`)
and crash minidumps (`dumps\`). The app's own settings and log are in `%LOCALAPPDATA%\Unmark`.

## Build from source

You need:
- Windows 10/11 and Visual Studio 2022 or its Build Tools (MSVC with C++23)
- CMake 3.28+, Ninja, and [vcpkg](https://vcpkg.io) (manifest mode)
- The .NET SDK 10 or later, for the app

```powershell
. .\scripts\devenv.ps1                       # enter the MSVC dev shell (and find vcpkg)
.\scripts\build.ps1                          # x64-debug: configure, build, run the tests
dotnet build src\ui\Unmark.sln -c Release -p:Platform=x64
dotnet test  src\ui\Unmark.App.Tests
.\scripts\package.ps1                        # release zip + symbols + SHA256SUMS.txt in dist\
```

| Preset | Use |
| --- | --- |
| `x64-debug` | Development: unsigned clients allowed, developer sandbox compiled in |
| `x64-release-dev` | Optimized, unsigned clients allowed; used for the unsigned 0.x releases |
| `x64-release` | Production: clients must be signed by the service's own signer |

Warnings are errors. Binaries link the CRT statically and are built with `/guard:cf`,
`/CETCOMPAT` and `/DEPENDENTLOADFLAG:0x800`.

**Tests**

| Executable | Covers |
| --- | --- |
| `unmark_unit_tests` | Pure logic: paths, net change, noise rules, SQLite, audit chain, framing, JSON-RPC, AEAD, ETW decoding |
| `unmark_integration_tests` | File system and registry sandboxes: snapshots, tracking, vault, safe delete, the full uninstall pipeline |
| `unmark_service_tests` | The real pipe server in-process: squatting, client rejection, protocol abuse, authorization, track → plan → uninstall → restore over the pipe |
| `unmark_setup_tests` | Installer and updater: versions, checksums, release JSON, redirects, package validation, install/update/rollback against a fake OS layer |
| `Unmark.App.Tests` | The app's client layer, update checker, settings and resource completeness for every language |

Cases tagged `[admin]` (ETW sessions, USN journal reads, reboot deletions, the elevated
state-directory check) skip in a normal prompt. Run them with
`.\scripts\run-elevated-tests.ps1` from an elevated PowerShell. End-to-end tests run on a
disposable machine: use `.\scripts\e2e.ps1`, or `.\scripts\e2e-hyperv.ps1`, which
checkpoints a Hyper-V VM and reverts it afterwards.

**Developer sandbox.** `.\scripts\dev-sandbox.ps1` runs the real service host as your own
user. It has its own pipe and state, and nothing is installed. A Debug build of the app connects
to it when `UNMARK_DEV_PIPE` is set. The screenshots above were made this way. See
[docs/development.md](docs/development.md).

## Project layout

| Path | What |
| --- | --- |
| `src/engine` | The engine library: `core`, `crypto`, `fs`, `etw`, `snapshot`, `track`, `reconcile`, `vault`, `uninstall`, `persist`, `ipc`, `diag` |
| `src/service` | `unmark-service.exe`: pipe server, client identity, dispatcher, host, developer sandbox |
| `src/cli` | `unmark.exe`. It talks to the service, or runs the engine in-process with `--local` |
| `src/setup` | `unmark-setup.exe`: installer, updater and uninstaller |
| `src/ui` | The WinUI 3 app (.NET 10, unpackaged, never elevated). See [src/ui/README.md](src/ui/README.md) |
| `schemas/ipc` | The IPC contract (JSON Schema): 23 methods, 4 notifications |
| `tests` | Catch2 unit, integration, service and setup tests, and the E2E sample installer |
| `scripts` | Dev shell, build, package, sandbox, elevated tests, E2E |
| `docs` | Security model and development guide (English and 简体中文); screenshots |

## Known limitations

- **Unsigned 0.x releases.** The pipe can't pin a signer yet, so it trusts clients by install
  location (an admin-only folder). On update, the SHA-256 published with the release is the
  integrity anchor: it protects against corruption and tampering in transit, but not against a
  compromised release. Signed releases will close both gaps.
- **Same-user handle duplication.** A malicious process running as the same user as a genuine
  client can duplicate that client's pipe handle. That is a limit of caller verification on
  Windows. Privileged methods require an administrator anyway.
- **UAC-free administration.** The default `PrivilegedClients=administrators` lets an
  administrator uninstall from the non-elevated app without a UAC prompt. That is intended:
  UAC is not a security boundary, and only genuine clients from the install folder are accepted.
  Set `elevated` to require an elevated client.
- **Reboot-time deletes** are performed by Session Manager by name. Unmark refuses to schedule
  them on any path a standard user could redirect, but can't control what happens after it has
  scheduled them.
- **One thing at a time.** Only one install can be tracked at once, and tracking and
  uninstalling exclude each other, so every capture stays clean. A tracking session left open is
  cancelled after 24 hours.
- **Messages from the service** (for example tracking exclusion reasons) that the app doesn't
  recognise are shown in English.
- **Elevated paths in 0.1.x.** ETW process tracing, USN journal reads and reboot-time deletion
  are not yet covered by passing automated tests (see [CHANGELOG](CHANGELOG.md#known-issues)).

## Contributing

Bug reports, ideas and pull requests are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md)
first: it covers the build, the test suites, the code style and the security invariants a
change must keep. Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## Reporting a vulnerability

Please don't open a public issue for security problems. Report them privately as described in
[SECURITY.md](SECURITY.md).

## License

Unmark is released under the [MIT License](LICENSE). Third-party components and their licenses
are listed in [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt). The Windows App SDK
binaries in the app are covered by the Microsoft Software License Terms included there.
