# Contributing to Unmark

Thanks for helping. Unmark deletes things as LocalSystem, so the bar for changes is
deliberately high. This page explains how to get a change in.

## Before you start

- **Bugs:** open an issue with the Unmark version, the Windows build, what you did, what you
  expected and what happened. Logs help: the app logs to `%LOCALAPPDATA%\Unmark\logs`, the
  service to `%ProgramData%\Unmark\logs` (admin only).
- **Features:** open an issue first so we can agree on the approach before you write code.
- **Security problems:** don't open an issue. Follow [SECURITY.md](SECURITY.md).

## Setting up

See [docs/development.md](docs/development.md) for the toolchain, presets, the developer
sandbox and the test suites. The short version:

```powershell
. .\scripts\devenv.ps1
.\scripts\build.ps1                         # x64-debug build + tests
dotnet test src\ui\Unmark.App.Tests
```

## Rules for every change

1. **Keep the security invariants.** They are listed in [docs/security.md](docs/security.md).
   A change that weakens one needs a very good reason, written down in the pull request.
   Typical examples:
   - following a link;
   - deleting by path instead of by verified handle;
   - removing something without quarantining it first;
   - running a user-writable binary as SYSTEM;
   - trusting data from a user-writable location;
   - elevating the app.
2. **Tests come with the change.**
   - Pure logic gets unit tests.
   - Anything that touches the file system or registry gets an integration test in a sandbox.
   - Pipe behaviour gets a service test.
   - Mark tests that need elevation `[admin]` and tests that need the network `[.network]`.
3. **Zero warnings.** C++ and C# both build with warnings as errors. Don't suppress a warning
   without a comment saying why.
4. **Match the code around you.**
   - C++23: `Result<T>`/`UM_TRY` for errors (no exceptions across module boundaries), WIL for handles, `snake_case`.
   - C#: nullable enabled, MVVM via CommunityToolkit.Mvvm, source-generated JSON.
   - Comments explain *why*, not *what*.
5. **User-visible text is localized.**
   - Every string in the app goes into `Strings/en-US/Resources.resw` **and** `Strings/zh-Hans/Resources.resw`.
   - If you can't write the Chinese, add the key with the English text and say so in the pull request; a maintainer will translate it.
   - The resource tests fail on missing keys.
6. **Docs follow the code.** If you change behaviour, update the README and `docs/`. The
   Chinese documents (`README.zh-CN.md`, `docs/zh-CN/`) are maintained alongside the English ones;
   say in the pull request if you couldn't update them.
7. **The IPC contract is `schemas/ipc/unmark-rpc.v1.schema.json`.** Change it together with
   the service, the CLI and `Unmark.Client`.

## Pull requests

- One topic per pull request, with a description of what and why, and how you tested it.
  Include screenshots for UI changes.
- Make sure CI is green. Run the `[admin]` tests (`scripts\run-elevated-tests.ps1`) if you touched
  tracking, the vault, safe delete or the pipeline, and say so in the pull request.
- Add a line under `[Unreleased]` in [CHANGELOG.md](CHANGELOG.md).
- Commit messages: a short imperative subject line (`Fix lock prompt timeout handling`), then
  a body explaining why when it isn't obvious.

By contributing you agree that your contribution is licensed under the [MIT License](LICENSE).
