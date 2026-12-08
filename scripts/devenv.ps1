<#
.SYNOPSIS
    Imports the MSVC developer environment (x64) into the current PowerShell session and
    makes sure VCPKG_ROOT points at a usable vcpkg instance.

.DESCRIPTION
    Dot-source this script:  . .\scripts\devenv.ps1
    It locates the newest Visual Studio / Build Tools installation with the C++ toolset via
    vswhere, enters its Dev Shell, and falls back to the vcpkg bundled with Visual Studio when
    VCPKG_ROOT is not already defined.
#>
[CmdletBinding()]
param(
    [ValidateSet('x64', 'arm64')]
    [string] $Arch = 'x64'
)

$ErrorActionPreference = 'Stop'

if ($env:UNMARK_DEVENV_ARCH -eq $Arch -and (Get-Command cl.exe -ErrorAction SilentlyContinue)) {
    return
}

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path $vswhere)) {
    throw "vswhere.exe not found at '$vswhere'. Install Visual Studio 2022 (or Build Tools) with the C++ workload."
}

$installPath = & $vswhere -latest -prerelease -products * `
    -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
    -property installationPath
if (-not $installPath) {
    throw 'No Visual Studio installation with the MSVC x64 toolset was found.'
}

# VsDevCmd.bat calls vswhere.exe by name; make sure it can be found.
$env:PATH = "$(Split-Path -Parent $vswhere);$env:PATH"

$devShellModule = Join-Path $installPath 'Common7\Tools\Microsoft.VisualStudio.DevShell.dll'
Import-Module $devShellModule
$hostArch = if ([Environment]::Is64BitOperatingSystem) { 'x64' } else { 'x86' }
Enter-VsDevShell -VsInstallPath $installPath -SkipAutomaticLocation `
    -DevCmdArguments "-arch=$Arch -host_arch=$hostArch -no_logo" | Out-Null

if (-not $env:VCPKG_ROOT -or -not (Test-Path (Join-Path $env:VCPKG_ROOT 'scripts\buildsystems\vcpkg.cmake'))) {
    $bundled = Join-Path $installPath 'VC\vcpkg'
    if (Test-Path (Join-Path $bundled 'scripts\buildsystems\vcpkg.cmake')) {
        $env:VCPKG_ROOT = $bundled
    } else {
        throw 'VCPKG_ROOT is not set and Visual Studio does not bundle vcpkg. Clone https://github.com/microsoft/vcpkg and set VCPKG_ROOT.'
    }
}

$env:UNMARK_DEVENV_ARCH = $Arch
Write-Host "[unmark] MSVC environment: $installPath ($Arch); VCPKG_ROOT=$env:VCPKG_ROOT"
