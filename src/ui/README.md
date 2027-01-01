# Unmark desktop UI

Unprivileged WinUI 3 (Windows App SDK 1.8, unpackaged, self-contained) front end for the Unmark service.
It never elevates itself (`asInvoker` manifest); every system change is done by the service over the named pipe.

| Project | Purpose |
| --- | --- |
| `Unmark.Client` | Pipe client (framing, JSON-RPC 2.0, DTOs, source-generated JSON, server identity check). No WinUI dependency. Its exception messages are English diagnostics; the app maps them to localized text. |
| `Unmark.App` | The WinUI 3 app (MVVM with CommunityToolkit.Mvvm). `Core\` holds its WinUI-free logic (version parsing, update check, settings, install layout, registry display) and must stay free of WinUI types. |
| `Unmark.App.Tests` | xUnit tests for the client layer (frames, envelopes, DTOs, client against a fake pipe server), for `Unmark.App\Core` (compiled in as linked files) and for the string resources. No WinUI dependency. |

## Requirements
.NET SDK 10 or newer (built with 11.0.100), Windows 10 1809+ / Windows 11. No Visual Studio needed.

## Build, test, run
```
dotnet build src/ui/Unmark.sln -c Release -p:Platform=x64
dotnet test  src/ui/Unmark.App.Tests
src/ui/artifacts/bin/Unmark.App/x64/Release/net10.0-windows10.0.22621.0/win-x64/Unmark.exe
```
Use `-p:Platform=ARM64` for ARM64. Warnings are errors.

## Service connection
Pipe `\\.\pipe\unmark-service-v1`, frames = uint32 LE length + UTF-8 JSON (1 byte to 8 MiB).
The pipe is opened with `CreateFile` using explicit rights (FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
SECURITY_IDENTIFICATION) because the server DACL withholds FILE_APPEND_DATA. Before any byte is sent the server is verified:
`GetNamedPipeServerProcessId` -> the PID must be the one the Service Control Manager reports for the running
`UnmarkSvc` service -> image must be `unmark-service.exe` -> token user must be LocalSystem when readable, else the
service's configured account (`lpServiceStartName`) must be LocalSystem. Windows never lets a standard or UAC-filtered
user open a service process (`OpenProcess` fails with access denied even for `PROCESS_QUERY_LIMITED_INFORMATION`), so
for those callers the image is taken from the service's SCM configuration (`lpBinaryPathName`: the text inside the first
pair of quotes, or up to the first space when unquoted; anything else is rejected) and the account must be LocalSystem.
The PID match ties that configuration to the pipe server. Any other `OpenProcess` failure rejects the server.
`ServerVerifier.Evaluate` is the pure decision over the gathered `ServerFacts` (unit-tested).
If the service is not running the app starts normally, shows "Unmark service is not available" and keeps retrying with backoff.

Non-administrators only see their own installs; `quarantine.list` / `audit.query` without a session filter need an
administrator and are reported as "Administrator permission required".

## Settings
Per-user settings live in `%LOCALAPPDATA%\Unmark\settings.json` (an unpackaged app has no `ApplicationData`), written
atomically (temp file in the same folder, flushed, renamed over the old one):

| Key | Default | Meaning |
| --- | --- | --- |
| `language` | `"system"` | `"system"`, `"en-US"` or `"zh-Hans"` |
| `checkForUpdates` | `true` | automatic update check at startup |
| `lastUpdateCheckUtc` | `null` | time of the last successful check |
| `skippedVersion` | `null` | version (without `v`) whose banner the user dismissed with "Skip this version" |

Diagnostics go to `%LOCALAPPDATA%\Unmark\logs\unmark-<date>.log`.

## Languages (i18n)
English (`en-US`, the default/fallback) and Simplified Chinese (`zh-Hans`). Strings are MRT Core resources in
`Unmark.App\Strings\<language>\Resources.resw`:
- XAML uses `x:Uid` (`Nav_Dashboard.Content`, `Nav_Dashboard.[using:Microsoft.UI.Xaml.Automation]AutomationProperties.Name`,
  `Nav_Dashboard.[using:Microsoft.UI.Xaml.Controls]ToolTipService.ToolTip`, ...).
- Code uses `Helpers\Loc`: `Loc.Get("Key")`, `Loc.Format("Key", args)` (current culture), `Loc.Plural("Key", n)`
  (picks `Key_One` / `Key_Other`; `{0}` is the count) and `Loc.Sentences(...)` (joins sentences; no space after
  full-width punctuation).
- Wire enumerations (states, outcomes, plan actions, flags, ...) are shown through `Format.Enum(kind, value)`, i.e. the
  resource `Enum_<kind>_<value>`; values this version does not know fall back to "Title case".
- Server-provided free text (plan reasons, item results, exclusion reasons, progress notes, run/session errors) goes
  through `Format.ServerText` (`Core\ServerText.cs`), display only: the text is split where the engine joins phrases
  (`"; "`), every fixed engine phrase it knows (and a few patterns such as `refused: {0}`, `could not archive: {0}`) is
  shown through its `Srv_*` resource, and everything else (paths, names, Windows error text, phrases of a newer
  service) stays as sent. When the engine gains a phrase, add it to `ServerText` and to every `Resources.resw`
  (`ServerTextTests` checks both languages and that English reproduces the sent text exactly). Nothing translated is
  ever sent back to the service. File paths, registry paths, product names and technical identifiers are never translated.
- List items need a spoken name: a ListView/ItemsControl item is announced by its `ToString()`, so every item
  template's view model overrides it (`ListAccessibilityTests` checks the views). Registry paths in the
  current user's own hive (`HKU\<own SID>\...`, `HKEY_USERS\<own SID>\...`) are *displayed* as `HKCU\...`.

The language is chosen in Settings ("System default", "English", "简体中文", each named in its own language) and applies at
the next start ("Restart now" restarts the app). At startup, before `InitializeComponent` loads any resource, `App` sets
`Microsoft.Windows.Globalization.ApplicationLanguages.PrimaryLanguageOverride` (Windows App SDK 1.6+, works for unpackaged
apps, process-wide and not persisted, so it is set on every start) and the .NET `CurrentCulture`/`CurrentUICulture`
(`en-US` or `zh-CN`) so dates, numbers and sizes match. "System default" sets no override: MRT Core picks the first
language of the Windows preferred-language list that the app has, falling back to English, and formats follow the Windows
regional settings. (The WinRT `Windows.Globalization.ApplicationLanguages` does not work for unpackaged apps.)

### Adding a language
1. Copy `Strings\en-US\Resources.resw` to `Strings\<BCP-47 tag>\Resources.resw` and translate every `<value>`; keep every
   `{n}` placeholder; give `_One`/`_Other` pairs the same text if the language has no plural forms.
2. Add the tag to `Core\AppSettings.cs` (`AppLanguages`: constant, `All`, `ResourceLanguage`, `FormattingCulture`), its
   native name to `SettingsViewModel.LanguageNames` (same order) and the language to `ResourceTests.Languages`.
3. `dotnet test src/ui/Unmark.App.Tests` checks that every language has the same keys, no empty values, the same
   placeholders per key, valid format strings, and that every `x:Uid` and every key used in code exists.

## App icon
`Assets\Unmark.ico` (16-256 px) is the exe icon (`<ApplicationIcon>`) and the window/taskbar icon (`AppWindow.SetIcon`);
`Unmark-32.png` is the 16-DIP title bar logo and `Unmark-64.png` the logo in Settings > About. `Assets\**` ships as
content next to the exe.

The sources are SVG: `assets\brand\unmark-logo.svg` for 64 px and up, and `assets\brand\small\unmark-<size>.svg` for
16-48 px, which are drawn on the pixel grid of their size (scaling the large one down would blur the edges).
`Unmark.ico` and `Unmark-256.png` are the same files as in `assets\brand`; replace both copies together.

## Updates
Releases come from GitHub `amemiya02/unmark`: `GET https://api.github.com/repos/amemiya02/unmark/releases/latest` with
`Accept: application/vnd.github+json` and `User-Agent: Unmark/<version>` only (no personal data, no token). Tags are
`vMAJOR.MINOR.PATCH`; drafts and prereleases are ignored; 404 means "no releases yet" (= up to date).
- Automatic check: about 5 s after startup, at most once per 24 h, if enabled; failures are only logged.
- Manual check: Settings > Updates > "Check for updates" shows up to date / new version / the error.
- Machine policy: `HKLM\SOFTWARE\Unmark\Policy` DWORD `DisableUpdateCheck` = 1 disables every check (GitHub is never
  contacted) and Settings says "Update checks are disabled by your administrator".
- A newer version shows a dismissible banner under the title bar: "Release notes" (plain text, link to GitHub),
  "Update and restart", "Skip this version".
- If the installed version (`HKLM\SOFTWARE\Unmark\Install` `CurrentVersion`, see the hand-over rule below) is already at
  least the latest release and is not this copy (e.g. an older app started from a kept previous version folder), the
  banner says "A newer version of Unmark is installed" and offers "Restart into the installed version" instead.

"Update and restart" (the app itself is never elevated):
1. Offered only when the app runs from `%ProgramFiles%\Unmark\app\` (or a legacy `%ProgramFiles%\Unmark\<version>\app\`)
   and `..\unmark-setup.exe` exists; otherwise the user is pointed to the GitHub release page.
2. Refused while the service reports an active tracking session or uninstall run (`system.status`).
3. After a confirmation dialog, runs `unmark-setup.exe update --version X.Y.Z --no-pause --launch` (unelevated, hidden
   console). `unmark-setup` requests UAC itself, downloads and verifies the release before touching the installation,
   closes the running UI only when swapping `%ProgramFiles%\Unmark\` in place, and relaunches the updated `Unmark.exe`
   unelevated. The version must be what unmark-setup accepts: `MAJOR.MINOR.PATCH`, ASCII digits, no leading zeros, each
   part at most 65535.
4. Exit codes (stable; meanings never change):

   | Code | Meaning | App |
   | --- | --- | --- |
   | 0 | installed | hand-over (below) |
   | 1 | usage error or cancelled | message |
   | 2 | not elevated / UAC declined | message |
   | 3 | download or network error (includes a server certificate that does not chain to a root of the local machine's Trusted Root store) | message |
   | 4 | integrity check failed (checksum, package content, version, signer) | message |
   | 5 | Unmark is busy (tracking session or uninstall run), or another unmark-setup is running | message |
   | 6 | the new service failed to start; the previous version was restored | message |
   | 7 | install failed (files, registry, service); older updaters also used it for a failed late registration step after the switch | hand-over if installed, else message |
   | 8 | already up to date, or downgrade refused | hand-over if installed, else message |
   | 9 | installed and running, but a late registration step (Start menu shortcut, Apps & features entry, install record) failed | hand-over with a warning, else message |
   | 10 | (`check` only) an update is available | - |
   | 11 | (`check`, and `update` without `--version`) update checks are disabled by policy; never returned for `update --version` | - |

5. Hand-over after 0, 7, 8 or 9: the app reads `HKLM\SOFTWARE\Unmark\Install` `CurrentDir` and `CurrentVersion` (REG_SZ,
   64-bit view). It starts `CurrentDir\app\Unmark.exe` (unelevated) and exits when `CurrentDir` is inside
   `%ProgramFiles%\Unmark\`, `app\Unmark.exe` exists, `CurrentVersion` is at least the requested version and `CurrentDir`
   is not the folder this app runs from. After 7 or 9 it first shows "installed, but some shortcuts or registration steps
   failed; see `%ProgramData%\Unmark\logs\setup.log`". If no hand-over is possible, 0 asks the user to start Unmark from
   the Start menu and 7/8/9 show their message.

Machine policy in unmark-setup: with `DisableUpdateCheck` = 1, `unmark-setup check` and `unmark-setup update` without
`--version` exit with 11 and never contact GitHub; an administrator's explicit `update --version X.Y.Z` stays allowed.

## Version
`project(unmark VERSION x.y.z)` in the repository's `CMakeLists.txt` is the only product version. `Directory.Build.props`
reads it (MSBuild property functions) into `Version`, `AssemblyVersion`/`FileVersion` (`x.y.z.0`) and
`InformationalVersion` (`x.y.z`, no source revision suffix) for every project here, and fails the build when it cannot
find it; project files must not set a version. `app.manifest`'s `assemblyIdentity` is a fixed `1.0.0.0` (not the product
version). `scripts\package.ps1` checks `app\Unmark.exe`'s FileVersion/ProductVersion against the CMake version, and
`ProductVersionTests` checks the built assemblies.

## Developer harness (Debug builds only)
MSBuild property `UnmarkDevHarness` (default `true` for Debug, `false` otherwise) defines `UNMARK_DEV_HARNESS`. Only then,
if the environment variable `UNMARK_DEV_PIPE` holds a full pipe path starting with `\\.\pipe\unmark-dev-`, the app connects
to that pipe **without** the server identity check (a warning is logged) - for a sandboxed, non-SYSTEM
`unmark-service.exe --console --sandbox <dir>` used for live testing and screenshots. The sandbox, like the installed
service, only accepts clients from trusted folders, so start it with the app's output folder trusted
(`scripts\dev-sandbox.ps1 -TrustClientDir "$PWD\src\ui\artifacts\bin\Unmark.App"`, i.e. `--trust-client-dir <absolute path>`):
```
dotnet build src/ui/Unmark.sln -c Debug -p:Platform=x64
set UNMARK_DEV_PIPE=\\.\pipe\unmark-dev-v1
src\ui\artifacts\bin\Unmark.App\x64\Debug\net10.0-windows10.0.22621.0\win-x64\Unmark.exe
```
Release builds do not contain this code path (`-p:UnmarkDevHarness=true` would add it; never ship such a build).
