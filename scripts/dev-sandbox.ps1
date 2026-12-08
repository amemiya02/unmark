<#
.SYNOPSIS
    Runs the Unmark service as a DEVELOPMENT SANDBOX under the current (non-elevated) user,
    for live UI testing, screenshots and debugging without installing anything.

.DESCRIPTION
    Starts  unmark-service.exe --console --sandbox <dir> [...]  from a build of the x64-debug
    preset (the only preset with UNMARK_DEV_HARNESS=ON; release builds do not contain the mode).

    The sandbox runs the real service host, isolated from an installed service:
      * state (database, vault, logs) in <dir>\state, with ordinary user ACLs;
      * pipe \\.\pipe\unmark-dev-v1, or \\.\pipe\unmark-dev-<suffix> with -PipeSuffix; it can
        never use the production pipe \\.\pipe\unmark-service-v1;
      * audit anchor below HKCU\Software\Unmark\DevSandbox\State (one subkey per sandbox dir);
      * no client signature requirement, but clients must run from the build directory or
        from a -TrustClientDir (absolute path); everything else is rejected. A Debug build
        of the app needs -TrustClientDir "$PWD\src\ui\artifacts\bin\Unmark.App";
      * no USN journal / ETW tracking unless the prompt is elevated (snapshots only);
      * -ScanRoot / -RegistryRoot (HKCU\... only) / -LeftoverRoot replace the default
        tracking and leftover roots, e.g. to keep a tracking demo inside a temp folder.
    A UAC-filtered administrator may call privileged methods (policy "administrators"); a
    standard user gets a read-only service.

    Talk to it with the CLI from the same build:
      .\build\x64-debug\bin\unmark.exe --pipe \\.\pipe\unmark-dev-v1 --no-verify-server status
    Stop it with Ctrl+C.

.EXAMPLE
    .\scripts\dev-sandbox.ps1
    .\scripts\dev-sandbox.ps1 -Dir D:\Temp\unmark-sandbox -PipeSuffix screens
    .\scripts\dev-sandbox.ps1 -TrustClientDir "$PWD\src\ui\artifacts\bin\Unmark.App"
    .\scripts\dev-sandbox.ps1 -ScanRoot $env:TEMP\demo\Programs -RegistryRoot 'HKCU\Software\UnmarkDemo'
#>
[CmdletBinding()]
param(
    [string] $Dir = (Join-Path $env:LOCALAPPDATA 'Unmark\dev-sandbox'),
    [string] $PipeSuffix = '',
    [string[]] $TrustClientDir = @(),
    [string[]] $ScanRoot = @(),
    [string[]] $RegistryRoot = @(),
    [string[]] $LeftoverRoot = @(),
    [string] $BinDir = ''
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if (-not $BinDir) { $BinDir = Join-Path $root 'build\x64-debug\bin' }
$service = Join-Path $BinDir 'unmark-service.exe'
if (-not (Test-Path $service)) { throw "$service not found: build the x64-debug preset first (.\scripts\build.ps1)" }

New-Item -ItemType Directory -Force $Dir | Out-Null
$arguments = @('--console', '--sandbox', (Resolve-Path $Dir).Path)
if ($PipeSuffix) { $arguments += @('--pipe-name', "unmark-dev-$PipeSuffix") }
foreach ($d in $TrustClientDir) { $arguments += @('--trust-client-dir', $d) }
foreach ($d in $ScanRoot) { $arguments += @('--scan-root', $d) }
foreach ($k in $RegistryRoot) { $arguments += @('--registry-root', $k) }
foreach ($d in $LeftoverRoot) { $arguments += @('--leftover-root', $d) }

& $service @arguments
exit $LASTEXITCODE
