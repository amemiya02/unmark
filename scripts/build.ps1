<#
.SYNOPSIS
    Configures, builds and tests the native Unmark components (engine, service, CLI, tests).

.EXAMPLE
    .\scripts\build.ps1                       # x64-debug, build + unit tests
    .\scripts\build.ps1 -Preset x64-release   # production configuration
    .\scripts\build.ps1 -NoTest
    .\scripts\build.ps1 -TestFilter "[net_change]"
#>
[CmdletBinding()]
param(
    [ValidateSet('x64-debug', 'x64-release', 'x64-release-dev')]
    [string] $Preset = 'x64-debug',
    [switch] $NoTest,
    [switch] $Clean,
    [string] $TestFilter = ''
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'devenv.ps1')

Push-Location $root
try {
    if ($Clean -and (Test-Path "build/$Preset")) {
        Remove-Item -Recurse -Force "build/$Preset"
    }
    cmake --preset $Preset
    if ($LASTEXITCODE -ne 0) { throw "CMake configure failed ($LASTEXITCODE)" }

    cmake --build --preset $Preset --parallel
    if ($LASTEXITCODE -ne 0) { throw "Build failed ($LASTEXITCODE)" }

    if (-not $NoTest) {
        $testPreset = if ($Preset -like 'x64-release*') { 'x64-release' } else { 'x64-debug' }
        if ($Preset -ne 'x64-debug' -and $Preset -ne 'x64-release') {
            ctest --test-dir "build/$Preset" --output-on-failure
        } elseif ($TestFilter) {
            & "build/$Preset/bin/unmark_unit_tests.exe" $TestFilter
        } else {
            ctest --preset $testPreset
        }
        if ($LASTEXITCODE -ne 0) { throw "Tests failed ($LASTEXITCODE)" }
    }
} finally {
    Pop-Location
}
