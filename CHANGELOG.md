# Changelog

All notable changes to Unmark are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.4] - 2027-01-01

### Changed

- **New app icon.** A slab with a slot cut exactly to size, which leaves the letter U, and the piece
  that came out of it lifted straight up: remove exactly what was recorded, and be able to put it
  back. It replaces the blue gradient tile in the app, the executables and the README.

### Fixed

- **A new icon now reaches the executables in incremental builds.** The build did not track the
  `.ico` as an input of the version resource, so replacing it left the old icon in binaries that
  were already built.

## [0.1.3] - 2026-12-09

### Changed

- **Fixed install directory (`%ProgramFiles%\Unmark\`) with atomic backup-and-rollback updates.**
  Unmark now installs directly into `%ProgramFiles%\Unmark\` instead of creating a new
  `%ProgramFiles%\Unmark\<version>\` subfolder on every release, so Desktop shortcuts, taskbar
  pins, and `PATH` entries stay valid across updates and old version folders no longer
  accumulate.
- **In-place swap with automatic rollback and legacy cleanup.** Updates stage into
  `.staging-<version>`, close running Unmark processes under the install root, move the current
  files to `.backup-<id>`, move the new build into place, and verify that `UnmarkSvc` reaches
  `RUNNING`. If startup fails, the backup (or previous `0.1.x` version folder) and service
  configuration are restored automatically; once the new service is running, backups and any
  legacy `0.1.x` version folders are removed.
- **Seamless self-update relaunch (`update --launch`).** `unmark-setup.exe update` now relocates
  itself out of the install directory before elevating so it can replace itself in place, and
  **Update and restart** passes `--launch` so the non-elevated launcher starts the updated
  desktop app after the update finishes.

## [0.1.2] - 2026-12-09

### Added

- **On-demand "Start service" button in the desktop app.** When the background `UnmarkSvc`
  service is stopped, the app now shows a **Start service** button in the top service banner, on
  the Dashboard card, and in Settings → Service connection. The app itself stays unprivileged
  (`asInvoker`): clicking the button launches `%SystemRoot%\System32\sc.exe start UnmarkSvc`
  with an on-demand Windows administrator prompt, reports cancellation or startup errors, and
  reconnects automatically once the service is running.

### Fixed

- **Immediate connection error updates and logging.** Dashboard and Settings now refresh right
  away when a connection attempt fails instead of waiting up to 15 seconds on "Not connected
  yet", and connection failures are written to the app log (`%LOCALAPPDATA%\Unmark\logs`).

## [0.1.1] - 2026-12-08

### Fixed

- **The app and the CLI couldn't reach the service unless they ran as administrator.** Before
  talking to the service they check that it really is the Unmark service, and that check tried
  to open the service's process, which Windows never allows a standard or non-elevated user to
  do. They now read the service's program and account from Windows' service configuration
  instead, which is still tied to the pipe by the service's process ID.
- **The installer's administrator prompt could stay hidden.** When `unmark-setup.exe` was
  started from Explorer and Windows Terminal is the default terminal, Windows only flashed a
  shield icon in the taskbar instead of showing the prompt. Setup now gives the request its
  console window as the owner, so Windows can show the prompt in front, and tells you to look
  for the flashing icon if no prompt appears.
- **Unsigned releases accepted clients from anywhere.** The documentation says that until
  releases are signed, the service only accepts clients installed in its administrator-only
  folder, but the service didn't check this. It now rejects clients from any other folder
  (folders listed in the `TrustedClientDirectories` policy are still accepted).

### Changed

- The dashboard no longer says "Running with administrator rights" for an administrator
  account. The app itself never runs elevated, so it now says that the account is an
  administrator's and that the service makes the system changes.

## [0.1.0] - 2026-12-08

The first public release.

### Added

- **Install tracking.** A private ETW real-time session (kernel process, file and registry
  providers), USN journal deltas and before/after snapshots of the registry, services,
  scheduled tasks, firewall rules, certificates, WMI subscriptions and environment variables.
  Changes are reduced to a net change, attributed to the installer's process tree, scored and
  noise-filtered.
- **The 5-stage uninstaller.** Vendor uninstaller (never as SYSTEM when anything it touches is
  user-writable) → services and file locks via Restart Manager, with user prompts → manifest
  cleanup through the Reparse Point Guard → reboot-time deletion of locked files → a reviewed
  leftover scan.
- **Quarantine vault.** AES-256-GCM per entry, a DPAPI-protected master key, 14–30 day
  retention, and restore of a single entry or a whole run.
- **A tamper-evident audit log.** Hash-chained, HMAC-keyed, append-only, anchored in HKLM.
- **The `UnmarkSvc` LocalSystem service.** A hardened JSON-RPC 2.0 named pipe with client
  identification, location and signature checks, authorization, lanes and resource budgets.
- **`unmark.exe` CLI.** Every protocol method, `run` to track a whole install in one command,
  `remove` to plan, review and uninstall, `--json` output, and `--local` for an in-process
  engine without the service.
- **Desktop app (WinUI 3, .NET 10).** Dashboard, installs, install details, tracking, the
  uninstall wizard with lock prompts and leftover review, quarantine, and the activity log. It
  never runs elevated.
- **Simplified Chinese.** The app is fully translated; the language follows Windows or can be
  chosen in Settings.
- **`unmark-setup.exe`.** Installs side by side into `%ProgramFiles%\Unmark\<version>`,
  registers the service, the Start menu shortcut and the Apps entry, updates from GitHub
  Releases with checksum validation and rollback, and uninstalls (keeping user data unless
  `--purge-data` is given).
- **Update checks in the app.** Automatic (daily, can be turned off) or manual, with
  **Update and restart**. The `DisableUpdateCheck` machine policy turns them off.
- **Developer sandbox.** `unmark-service --console --sandbox` runs the service host as the
  current user for development, live UI testing and screenshots.
- **App icon and brand assets** in `assets/brand`.

### Fixed (before release)

- Pipe clients with a full administrator token (UAC turned off, the built-in Administrator
  account, elevated clients) were treated as standard users.

### Known issues

- The elevated code paths are not yet verified by automated tests: the `[admin]` test cases
  (ETW process tracing, USN journal reads, reboot-time deletion) fail or hang on the hosted CI
  runner. Tracking without ETW (snapshots), uninstalling, quarantine and restore are covered by
  the regular test suites.

### Security

- The 0.1.0 binaries are **not Authenticode-signed**. Clients are trusted by install location,
  and updates by the release checksum fetched over HTTPS. See
  [docs/security.md](docs/security.md#residual-risks).

[Unreleased]: https://github.com/amemiya02/unmark/compare/v0.1.4...HEAD
[0.1.4]: https://github.com/amemiya02/unmark/releases/tag/v0.1.4
[0.1.3]: https://github.com/amemiya02/unmark/releases/tag/v0.1.3
[0.1.2]: https://github.com/amemiya02/unmark/releases/tag/v0.1.2
[0.1.1]: https://github.com/amemiya02/unmark/releases/tag/v0.1.1
[0.1.0]: https://github.com/amemiya02/unmark/releases/tag/v0.1.0
