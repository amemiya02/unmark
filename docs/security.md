# Security model

**English** · [简体中文](zh-CN/security.md)

Unmark runs a LocalSystem service whose job is to delete files, registry keys and system
objects on request. That makes it an attractive target: if a standard user, a sandboxed process
or a malicious installer could steer it, they would get SYSTEM-level deletion (or worse) for
free. This document lists the invariants the code keeps, and why.

- [Threat model](#threat-model)
- [Invariants](#invariants)
- [The pipe](#the-pipe)
- [Installer and updater](#installer-and-updater)
- [Residual risks](#residual-risks)

## Threat model

| Actor | Can do | Must not be able to |
| --- | --- | --- |
| Standard user (Medium IL) | Run any code as themselves, create files and links in their profile and in world-writable folders, open the pipe | Make the service change anything, see other users' installs, plant data the service trusts, redirect a service file operation |
| Sandboxed / Low-IL / AppContainer process | Very little | Open the pipe at all |
| Malicious installer being tracked | Anything an installer can (often as admin) | Make the uninstaller delete things it didn't create, or hide what it changed |
| Network attacker | Observe or modify traffic | Reach the pipe (remote clients rejected), alter an update in transit |
| Administrator | Everything | (Trusted: Unmark protects against mistakes here, not malice) |

## Invariants

1. **No drivers, no injection, no hooking.** Tracking uses documented ETW providers
   (`Microsoft-Windows-Kernel-Process`, `-File`, `-Registry`) in a private real-time session, the
   USN journal and before/after snapshots. Nothing is loaded into other processes.
2. **A hardened pipe** (details [below](#the-pipe)).
3. **Authorization.**
   - State-changing methods need an administrator. With policy `PrivilegedClients=elevated`
     the administrator must also be elevated.
   - Standard users can read their own installs only; other users' sessions and runs are
     reported as *not found*, so their existence doesn't leak.
   - Notifications follow the same rule.
4. **Reparse Point Guard.**
   - Links are never followed.
   - Every deletion is handle-based: open without following links, verify the final path, then delete through that handle.
   - Where a link is the target, only the link itself is removed.
   - The service process enables `ProcessRedirectionTrustPolicy`, so it never follows junctions created by non-administrators.
   - Every `CreateFile` on a user-supplied path uses SQOS identification.
5. **No silent destruction.**
   - Anything modified since the install is skipped unless the user confirms it, and that is re-checked at execution time.
   - Low-confidence items start unticked.
   - Before a run starts, the app lists every step that cannot be restored from quarantine.
6. **No blind registry overwrites.**
   - A value the installer changed is set back to its exact previous data, and only while it still holds what the installer wrote.
   - PATH-like values (`PATH`, `PSModulePath`, …) are edited token by token, so entries added by other programs survive.
7. **Quarantine first.**
   - Every destructive action archives its target into the vault before acting: one AES-256-GCM container per entry, under a master key protected with DPAPI (LocalSystem).
   - Entries are kept for 14–30 days. A whole run restores in reverse order.
8. **Tamper-evident audit.**
   - Every action is appended to an append-only log in which each row is chained by HMAC-SHA-256 to the previous one.
   - The head (row count, last id, hash) is anchored in `HKLM\SOFTWARE\Unmark\State`, which makes truncation and rollback detectable.
   - A detected violation is sticky: it is reported after restarts, and the anchor is never advanced over a bad chain or moved backwards.
   - A missing key or anchor for a non-empty log counts as a violation.
9. **A trusted state directory.**
   - `%ProgramData%\Unmark` is verified before anything in it is opened.
   - A tree a non-administrator could have prepared (a foreign owner, a writable ACE, or any reparse point) is moved aside and recreated.
   - A database, WAL file or key planted by a standard user is therefore never trusted.
10. **The vendor uninstaller is judged before it runs.** It is never started as SYSTEM if its executable, any path in its arguments, a script-host target or any parent folder is writable by a non-administrator. The SYSTEM child gets a private `TEMP` and a system-only `PATH`.
11. **The UI is never elevated.** It is `asInvoker` and asks the service for everything, and the service verifies who is asking. Only the installer and updater (`unmark-setup.exe`) run elevated, and they start the app unelevated.

## The pipe

`\\.\pipe\unmark-service-v1`, JSON-RPC 2.0. Each message is a frame: a `uint32` little-endian length followed by UTF-8 JSON (1 byte to 8 MiB).

- **DACL** (`D:P(D;;GA;;;NU)(D;;GA;;;AN)(A;;GA;;;SY)(A;;0x0012008B;;;BA)(A;;0x0012008B;;;AU)S:(ML;;NWNR;;;ME)`):
  - Network logons and anonymous users are denied.
  - Clients get read/write data only, without `FILE_CREATE_PIPE_INSTANCE`, so they cannot create rogue server instances.
  - The mandatory label shuts out everything below Medium integrity.
- **`FILE_FLAG_FIRST_PIPE_INSTANCE` and `PIPE_REJECT_REMOTE_CLIENTS`.**
  - A squatted name makes the service refuse to start instead of sharing it.
  - A listening instance always exists while the service runs.
  - The service starts automatically at boot (not delayed), so it owns the name before users log on.
- **Client identification.**
  - PID, then the impersonation token duplicated at identification level.
  - AppContainer tokens and tokens below Medium integrity are rejected.
- **Client authentication, in order:**
  1. The image is on a local fixed volume, inside an admin-only install folder. This is checked before any file is opened, so a UNC or WebDAV path can't coerce authentication.
  2. The image carries an Authenticode signature pinned to the service's own signer, verified through a handle that doesn't follow links.
  3. The authorization decision is made.
  - Builds that allow unsigned clients (`UNMARK_ALLOW_UNSIGNED_CLIENTS`: the unsigned 0.x releases and the development presets) skip step 2 unless the `RequireSignedClients` policy is set. Step 1 always applies; only LocalSystem clients are exempt. On an unsigned release, setting `RequireSignedClients` locks out every client except LocalSystem, because the service has no signer to pin.
- **Resource limits.**
  - Handshake deadline: 5 s.
  - Connections: 64 in total. Connections still waiting to be identified: 16 in total, 2 per process, 4 per user. Identified connections: 8 per user.
  - Unidentified clients get frames of 1 MiB at most.
  - Each connection may have 4 requests in flight and 32 MiB of queued output; inbound data is capped at 64 MiB globally.
  - Batches are capped at 16 requests.
- **Lanes.**
  - Privileged clients' control messages (respond, cancel, status, ping, subscribe) get a lane of their own.
  - Privileged and standard work also run separately, so a standard user cannot starve prompt answers or cancellation.
- **Server verification by clients.**
  - Before sending a byte, the app and CLI check that the pipe server's PID is the one the Service Control Manager reports for `UnmarkSvc`, and that the service is running. A squatter can't fake that, so it is checked first. (The service creates the first pipe instance exclusively and doesn't start if the name is taken, so a running service owns its pipe. A pending one may not yet.)
  - They also check that its image is `unmark-service.exe` and its account is LocalSystem.
  - Windows never lets a standard or UAC-filtered user open a service process, not even to read its image name. For those callers the image comes from the service's SCM configuration (the executable in `lpBinaryPathName`: the quoted path, or an unquoted path up to the first space; anything else is rejected) and its configured account must be LocalSystem. The PID match is what ties that configuration to the pipe server; without it, a process that can't be opened is rejected.

## Installer and updater

`unmark-setup.exe` is the only component that runs elevated on purpose.

- **Loading and child processes.**
  - Imports are resolved from System32 only (`/DEPENDENTLOADFLAG:0x800`), so DLLs planted next to the exe in a Downloads folder are ignored.
  - `wmain` calls `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` before anything else is loaded.
  - System tools (such as `tar.exe`) are started by absolute System32 path. Apart from those, setup only starts itself (to elevate, or from a private copy when updating or uninstalling) and the installed app.
- **The package.**
  - Only the known top-level entries are accepted.
  - Links, hard links and reparse points are refused everywhere.
  - Files are copied without following links into a fresh admin-only `.staging-<version>` folder and validated there again, so there is no TOCTOU window between check and use.
  - The service binary's FILEVERSION must match the version being installed.
- **Fixed install directory with atomic rollback.**
  - The active installation always lives directly in `%ProgramFiles%\Unmark\`, keeping Start Menu shortcuts, user Desktop shortcuts, taskbar pins and `PATH` entries stable across updates.
  - During activation, existing top-level files are moved into a temporary admin-only `.backup-<hex>` folder before moving the validated staging files into place and running `unmark-service.exe --install`.
  - If the new service doesn't reach `RUNNING` within 60 s, the backup is moved back into place and restarted (exit code 6). Once the new service is running, the temporary backup and any legacy `0.1.x` version folders are deleted.
- **Updates.**
  - Downloads use HTTPS only (TLS 1.2+); redirects must stay on `https` and on `github.com`, `api.github.com` or `*.githubusercontent.com`.
  - TLS chains must end in a root from the machine's trusted root store, so a root certificate added only to the user's store can't intercept the elevated updater.
  - Downloads have size caps and are staged in a random admin-only folder.
  - The zip must match its line in the release's `SHA256SUMS.txt` before it is extracted (with the System32 `tar.exe`, which refuses `..`, absolute paths and extraction through links).
  - Once an installed version is Authenticode-signed, every new executable must be signed by the same certificate, and that signer is recorded in `HKLM\SOFTWARE\Unmark\Install`.
- **Uniqueness.** A mutex in a private namespace whose boundary requires Administrators keeps a second setup from running at the same time (exit code 5); standard users cannot squat it. If the namespace can't be created at all, setup warns and continues.
- **Uninstall.**
  - Data is kept by default.
  - `--purge-data` only walks a data folder that is admin-controlled, and asks for a typed confirmation unless `--quiet` is given.

## Residual risks

- **Unsigned 0.x releases.**
  - The pipe trusts clients by install location rather than by signer.
  - The update checksum protects against corruption and tampering in transit, but not against a compromised GitHub release.
  - The app's other files (DLLs, `*.json`) are not individually signed. Signed releases will add a signed catalog covering every file.
- **Same-user handle duplication.** A malicious process running as the same user as a genuine client can duplicate that client's pipe handle. Privileged methods require an administrator anyway.
- **`PrivilegedClients=administrators`** lets administrators work from the non-elevated app without a UAC prompt. UAC is not a security boundary; set `elevated` if you want one anyway.
- **Reboot-time deletes** are performed by name by Session Manager. Scheduling refuses any path a non-admin could redirect at that moment; what happens afterwards is outside Unmark's control.
- **Old state trees.** A state tree left by a pre-release dev build is only safe if no attacker still holds open handles to it from before it was secured.

To report a vulnerability, see [SECURITY.md](../SECURITY.md).
