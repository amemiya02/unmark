<#
.SYNOPSIS
    Builds an Unmark release package: dist\unmark-<ver>-win-x64.zip, the matching
    dist\unmark-<ver>-win-x64-symbols.zip and dist\SHA256SUMS.txt.

.DESCRIPTION
    1. Configures and builds the x64-release-dev preset with tests ON and runs ctest (from a
       normal prompt the [admin] cases skip).
       Why x64-release-dev and not x64-release: v0.1.0 binaries are NOT code-signed. The
       strict x64-release service requires its own binary to be Authenticode-signed and pins
       every client to that signer, so an unsigned production build rejects every client
       except SYSTEM. x64-release-dev accepts unsigned clients from the install directory
       (HKLM\SOFTWARE\Unmark\Policy RequireSignedClients=1 turns enforcement back on). Switch
       to x64-release once releases are signed.
    2. dotnet publish src\ui\Unmark.App (Release, x64, win-x64, self-contained) into app\.
    3. Assembles the flat release layout in dist\unmark-<ver>-win-x64\:
         unmark-setup.exe  unmark-service.exe  unmark.exe  app\ (Unmark.exe ...)
         LICENSE (copied from the repository root when present)  THIRD-PARTY-NOTICES.txt
       and checks it the way unmark-setup does (required files, no reparse points, file
       versions), plus app\Unmark.exe's FileVersion / ProductVersion.
    4. Zips it (PDBs go to the -symbols zip instead), verifies that %SystemRoot%\System32\tar.exe
       extracts it, and writes SHA256SUMS.txt ("<sha256>  <file>", sha256sum format) for both
       zips. Upload the three files to the GitHub release v<ver>.

    The version comes from project(unmark VERSION x.y.z) in CMakeLists.txt.

.EXAMPLE
    .\scripts\package.ps1
    .\scripts\package.ps1 -NoTest          # skip ctest (iteration only, never for a release)
#>
[CmdletBinding()]
param(
    [switch] $NoTest,
    [string] $OutDir = 'dist'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'devenv.ps1')

$preset = 'x64-release-dev'
$cmakeLists = Get-Content -Raw (Join-Path $root 'CMakeLists.txt')
if ($cmakeLists -notmatch 'project\(unmark\s+VERSION\s+(\d+\.\d+\.\d+)') {
    throw 'Cannot read the project VERSION from CMakeLists.txt'
}
$version = $Matches[1]
$name = "unmark-$version-win-x64"
$dist = Join-Path $root $OutDir
$stage = Join-Path $dist $name
$symbolsStage = Join-Path $dist "$name-symbols"
$zip = Join-Path $dist "$name.zip"
$symbolsZip = Join-Path $dist "$name-symbols.zip"
$sums = Join-Path $dist 'SHA256SUMS.txt'
$required = @('unmark-setup.exe', 'unmark-service.exe', 'unmark.exe', 'app\Unmark.exe')

function Assert-NoReparsePoints([string] $dir) {
    $links = Get-ChildItem -LiteralPath $dir -Recurse -Force -Attributes ReparsePoint -ErrorAction Stop
    if ($links) { throw "Reparse points in the package: $($links.FullName -join ', ')" }
}

function New-Zip([string] $from, [string] $to) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    if (Test-Path $to) { Remove-Item -Force $to }
    [IO.Compression.ZipFile]::CreateFromDirectory($from, $to, [IO.Compression.CompressionLevel]::Optimal, $false)
    $archive = [IO.Compression.ZipFile]::OpenRead($to)
    try {
        $bad = $archive.Entries | Where-Object { $_.FullName.Contains('\') -or $_.FullName.StartsWith('/') -or $_.FullName.Contains('..') }
        if ($bad) { throw "Unexpected entry names in ${to}: $($bad.FullName -join ', ')" }
    } finally {
        $archive.Dispose()
    }
}

Push-Location $root
try {
    Write-Host "== Unmark $version ($preset)" -ForegroundColor Cyan
    cmake --preset $preset -DUNMARK_BUILD_TESTS=ON
    if ($LASTEXITCODE -ne 0) { throw "CMake configure failed ($LASTEXITCODE)" }
    cmake --build --preset $preset --parallel
    if ($LASTEXITCODE -ne 0) { throw "Build failed ($LASTEXITCODE)" }
    if (-not $NoTest) {
        ctest --test-dir "build/$preset" --output-on-failure -j 4
        if ($LASTEXITCODE -ne 0) { throw "Tests failed ($LASTEXITCODE)" }
    }
    $bin = Join-Path $root "build/$preset/bin"

    Write-Host '== dotnet publish (self-contained desktop app)' -ForegroundColor Cyan
    $publish = Join-Path $root "build/$preset/publish/app"
    if (Test-Path $publish) { Remove-Item -Recurse -Force $publish }
    dotnet publish src/ui/Unmark.App -c Release -p:Platform=x64 -r win-x64 --self-contained -o $publish
    if ($LASTEXITCODE -ne 0) {
        throw "dotnet publish failed ($LASTEXITCODE). If src\ui is being changed right now, retry once it builds again."
    }
    if (-not (Test-Path (Join-Path $publish 'Unmark.exe'))) { throw 'dotnet publish produced no Unmark.exe' }

    Write-Host "== Assembling $stage" -ForegroundColor Cyan
    New-Item -ItemType Directory -Force $dist | Out-Null
    foreach ($p in $stage, $symbolsStage, $zip, $symbolsZip, $sums) {
        if (Test-Path $p) { Remove-Item -Recurse -Force $p }
    }
    New-Item -ItemType Directory $stage, $symbolsStage | Out-Null
    foreach ($exe in 'unmark-setup', 'unmark-service', 'unmark') {
        Copy-Item (Join-Path $bin "$exe.exe") $stage
        Copy-Item (Join-Path $bin "$exe.pdb") $symbolsStage
    }
    Copy-Item -Recurse $publish (Join-Path $stage 'app')
    # Managed / native PDBs of the app go to the symbols archive.
    $appDir = Join-Path $stage 'app'
    Get-ChildItem -LiteralPath $appDir -Recurse -Filter *.pdb | ForEach-Object {
        $rel = $_.FullName.Substring($appDir.Length + 1)
        $target = Join-Path (Join-Path $symbolsStage 'app') $rel
        New-Item -ItemType Directory -Force (Split-Path -Parent $target) | Out-Null
        Move-Item -LiteralPath $_.FullName $target
    }
    $license = Join-Path $root 'LICENSE'
    if (Test-Path $license) {
        Copy-Item $license $stage
    } else {
        Write-Warning 'LICENSE not found at the repository root: the package will not contain it.'
    }
    $notices = Join-Path $root 'THIRD-PARTY-NOTICES.txt'
    if (-not (Test-Path $notices)) { throw 'THIRD-PARTY-NOTICES.txt is missing at the repository root' }
    Copy-Item $notices $stage

    # The checks unmark-setup applies before installing.
    foreach ($rel in $required) {
        if (-not (Test-Path -LiteralPath (Join-Path $stage $rel) -PathType Leaf)) { throw "Missing $rel" }
    }
    Assert-NoReparsePoints $stage
    foreach ($exe in 'unmark-setup.exe', 'unmark-service.exe', 'unmark.exe') {
        $v = (Get-Item (Join-Path $stage $exe)).VersionInfo
        $fileVersion = '{0}.{1}.{2}' -f $v.FileMajorPart, $v.FileMinorPart, $v.FileBuildPart
        if ($fileVersion -ne $version) { throw "$exe has FILEVERSION $fileVersion, expected $version" }
    }
    # The app compares release tags with its own version: a stale version here means an endless "update available".
    # src\ui\Directory.Build.props takes it from CMakeLists.txt as well.
    $appInfo = (Get-Item (Join-Path $stage 'app\Unmark.exe')).VersionInfo
    $appFileVersion = '{0}.{1}.{2}.{3}' -f $appInfo.FileMajorPart, $appInfo.FileMinorPart, $appInfo.FileBuildPart, $appInfo.FilePrivatePart
    if ($appFileVersion -ne "$version.0") { throw "app\Unmark.exe has FileVersion $appFileVersion, expected $version.0" }
    if ($appInfo.ProductVersion -ne $version) { throw "app\Unmark.exe has ProductVersion '$($appInfo.ProductVersion)', expected $version" }

    Write-Host '== Archives and checksums' -ForegroundColor Cyan
    New-Zip $stage $zip
    New-Zip $symbolsStage $symbolsZip
    # Extract the way unmark-setup update does, and re-check the result.
    $probe = Join-Path ([IO.Path]::GetTempPath()) ("unmark-package-check-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory $probe | Out-Null
    try {
        & (Join-Path $env:SystemRoot 'System32\tar.exe') -x -f $zip -C $probe
        if ($LASTEXITCODE -ne 0) { throw "tar.exe could not extract $zip" }
        foreach ($rel in $required) {
            if (-not (Test-Path -LiteralPath (Join-Path $probe $rel) -PathType Leaf)) { throw "Extracted package lacks $rel" }
        }
        Assert-NoReparsePoints $probe
    } finally {
        Remove-Item -Recurse -Force $probe
    }
    $lines = foreach ($file in $zip, $symbolsZip) {
        '{0}  {1}' -f (Get-FileHash -Algorithm SHA256 $file).Hash.ToLowerInvariant(), (Split-Path -Leaf $file)
    }
    [IO.File]::WriteAllText($sums, (($lines -join "`n") + "`n"), [Text.UTF8Encoding]::new($false))

    Write-Host ''
    Get-Item $zip, $symbolsZip, $sums | ForEach-Object { '{0,-40} {1,12:N0} bytes' -f $_.Name, $_.Length }
    Get-Content $sums
    Write-Host "Package ready in $dist (upload the two zips and SHA256SUMS.txt to the release v$version)." -ForegroundColor Green
} finally {
    Pop-Location
}
