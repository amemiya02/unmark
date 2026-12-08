# Changelog

All notable changes to Unmark are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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

[Unreleased]: https://github.com/amemiya02/unmark/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/amemiya02/unmark/releases/tag/v0.1.0
