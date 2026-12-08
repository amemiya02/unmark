#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Runs every native test, including the [admin] cases that skip in a normal prompt
    (ETW sessions, USN journal reads, PendingFileRenameOperations, service registration).

.EXAMPLE
    # from an elevated PowerShell
    .\scripts\run-elevated-tests.ps1
    .\scripts\run-elevated-tests.ps1 -Preset x64-release
#>
[CmdletBinding()]
param(
    [ValidateSet('x64-debug', 'x64-release')]
    [string] $Preset = 'x64-debug',
    [switch] $NoBuild
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'devenv.ps1')

Push-Location $root
try {
    if (-not $NoBuild) {
        cmake --preset $Preset
        if ($LASTEXITCODE -ne 0) { throw "configure failed" }
        cmake --build --preset $Preset --parallel
        if ($LASTEXITCODE -ne 0) { throw "build failed" }
    }
    $bin = Join-Path $root "build/$Preset/bin"
    $failed = @()
    foreach ($exe in 'unmark_unit_tests', 'unmark_integration_tests', 'unmark_service_tests') {
        Write-Host "== $exe" -ForegroundColor Cyan
        & (Join-Path $bin "$exe.exe") --reporter console --durations no
        if ($LASTEXITCODE -ne 0) { $failed += $exe }
    }
    Write-Host "== admin-only cases (must not be skipped here)" -ForegroundColor Cyan
    & (Join-Path $bin 'unmark_integration_tests.exe') '[admin]' --reporter compact
    if ($LASTEXITCODE -ne 0) { $failed += 'integration [admin]' }
    if ($failed.Count -gt 0) {
        throw "failed: $($failed -join ', ')"
    }
    Write-Host "All native tests passed (elevated)." -ForegroundColor Green
}
finally {
    Pop-Location
}
