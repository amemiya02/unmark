#Requires -RunAsAdministrator
<#
.SYNOPSIS
    End-to-end run of the real product path on a disposable machine (ideally a Hyper-V VM;
    see e2e-hyperv.ps1): ETW process-tree tracking, USN journal, registry/system snapshots,
    5-stage uninstall, quarantine restore, leftover removal, audit-chain verification.

.DESCRIPTION
    Uses unmark.exe either in-process (-Mode Local, default: no service needed) or against the
    installed service (-Mode Service). -Mode Service uses the unmark.exe installed next to the
    service: the service only accepts clients from its own (admin-only) folder and the
    TrustedClientDirectories policy, so the one in -BinDir would be rejected. The sample
    installer writes to Program Files and HKLM, so run this only where that is acceptable.
    Every check prints PASS/FAIL; the exit code is the number of failed checks.

.EXAMPLE
    .\scripts\e2e.ps1 -BinDir .\build\x64-release\bin
    .\scripts\e2e.ps1 -BinDir C:\e2e\bin -Mode Service -PathToken
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $BinDir,
    [ValidateSet('Local', 'Service')] [string] $Mode = 'Local',
    [string] $StateDir = (Join-Path $env:TEMP "unmark-e2e-$(Get-Random)"),
    [switch] $PathToken
)

$ErrorActionPreference = 'Stop'
$BinDir = (Resolve-Path $BinDir).Path
$cli = Join-Path $BinDir 'unmark.exe'
if ($Mode -eq 'Service') {
    $service = Get-CimInstance Win32_Service -Filter "Name='UnmarkSvc'"
    if (-not $service) { throw 'the UnmarkSvc service is not installed' }
    $serviceImage = if ($service.PathName -match '^"([^"]+)"') { $Matches[1] } else { ($service.PathName -split '\s+')[0] }
    $cli = Join-Path (Split-Path -Parent $serviceImage) 'unmark.exe'
    if (-not (Test-Path $cli)) { throw "$cli not found: install unmark.exe next to the service" }
}
$installer = Join-Path $BinDir 'unmark_sample_installer.exe'
$installDir = Join-Path $env:ProgramFiles 'Unmark E2E Sample'
$vendorKey = 'HKLM:\SOFTWARE\Unmark E2E Sample'
$script:failures = 0

function Invoke-Unmark {
    param([Parameter(ValueFromRemainingArguments)] [string[]] $Arguments)
    $global = @('--json')
    if ($Mode -eq 'Local') { $global += @('--local', $StateDir) }
    $out = & $cli @global @Arguments 2>$null
    $code = $LASTEXITCODE
    $json = $null
    if ($out) { $json = ($out -join "`n") | ConvertFrom-Json -Depth 64 }
    [pscustomobject]@{ Code = $code; Json = $json }
}

function Check([string] $Name, [bool] $Condition) {
    if ($Condition) { Write-Host "PASS  $Name" -ForegroundColor Green }
    else { Write-Host "FAIL  $Name" -ForegroundColor Red; $script:failures++ }
}

# ---- 0. clean slate -----------------------------------------------------------------------
if (Test-Path $installDir) { throw "$installDir exists: run on a clean machine or remove it first" }

# ---- 1. tracked install -----------------------------------------------------------------------
$installArgs = @('install')
if ($PathToken) { $installArgs += '--path' }
$run = Invoke-Unmark run $installer --name 'Unmark E2E Sample' --publisher 'Unmark Test Publisher' --linger 5 -- @installArgs
Check 'tracked install finished' ($run.Code -eq 0 -and $run.Json.session.state -eq 'completed')
$sid = $run.Json.session.sessionId
Check 'install metadata detected' ($run.Json.session.displayName -eq 'Unmark E2E Sample' -and $run.Json.session.publisher -eq 'Unmark Test Publisher')

$files = (Invoke-Unmark artifacts $sid --category file --limit 1000).Json.items
$paths = $files | ForEach-Object { $_.path }
Check 'files of the install are in the manifest' (($paths -match 'sample_app\.exe').Count -ge 1 -and ($paths -match 'catalog\.db').Count -ge 1)
Check 'delayed child write attributed (ETW process tree)' (($paths -match 'late\.txt').Count -ge 1)
$reg = (Invoke-Unmark artifacts $sid --category registry --limit 1000).Json.items
Check 'vendor registry key in the manifest' (($reg | Where-Object { $_.path -match 'Unmark E2E Sample' }).Count -ge 1)
Check 'uninstall entry in the manifest' (($reg | Where-Object { $_.path -match 'UnmarkE2ESample' }).Count -ge 1)
$noise = $files | Where-Object { $_.path -match '\\Windows\\(Prefetch|Logs)\\' -and -not $_.excluded }
Check 'OS noise excluded' ($noise.Count -eq 0)

# ---- 2. the app runs and leaves runtime data --------------------------------------------------
& (Join-Path $installDir 'sample_app.exe') run
$localData = Join-Path $env:LOCALAPPDATA 'Unmark Test Publisher\Unmark E2E Sample'
Check 'runtime data created' (Test-Path $localData)
# A user edit after the install: must not be deleted silently.
Set-Content -Path (Join-Path $installDir 'config\settings.json') -Value '{"theme":"light","edited":true}'

# ---- 3. plan + uninstall -----------------------------------------------------------------------
$remove = Invoke-Unmark remove $sid --yes --locks close
Check 'uninstall run finished' ($remove.Json.state -in @('completed', 'completed_with_warnings'))
$runId = $remove.Json.runId
Check 'official uninstaller ran (stage 1)' (-not (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\UnmarkE2ESample'))
Check 'manifest cleanup removed the program files' (-not (Test-Path (Join-Path $installDir 'sample_app.exe')))
Check 'manifest cleanup removed the vendor key' (-not (Test-Path $vendorKey))
Check 'modified file kept without confirmation' (Test-Path (Join-Path $installDir 'config\settings.json'))
if ($PathToken) {
    $machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    Check 'PATH token removed, rest of PATH intact' (($machinePath -notmatch 'Unmark E2E Sample') -and ($machinePath -match 'System32'))
}
$leftovers = @($remove.Json.leftovers)
Check 'runtime leftovers found for review' (($leftovers | Where-Object { $_.path -match 'Unmark E2E Sample' }).Count -ge 1)

# ---- 4. 1-click restore, then remove again -------------------------------------------------
$restore = Invoke-Unmark quarantine restore --run $runId
Check 'restore succeeded' ($restore.Code -eq 0 -and -not ($restore.Json.results | Where-Object { $_.outcome -eq 'failure' }))
Check 'program files restored' (Test-Path (Join-Path $installDir 'sample_app.exe'))
Check 'vendor key restored' ((Get-ItemProperty $vendorKey -ErrorAction SilentlyContinue).Version -eq '1.2.3')

$again = Invoke-Unmark remove $sid --yes --locks close --skip-official --confirm-all
Check 'second uninstall finished' ($again.Json.state -in @('completed', 'completed_with_warnings'))
$ids = @($again.Json.leftovers | Where-Object { $_.path -match 'Unmark E2E Sample' } | ForEach-Object { $_.findingId })
if ($ids.Count -gt 0) {
    $lr = Invoke-Unmark leftovers remove $sid ($ids -join ',')
    Check 'reviewed leftovers removed' ($lr.Code -eq 0 -and -not (Test-Path $localData))
}
Check 'install directory gone' (-not (Test-Path (Join-Path $installDir 'sample_app.exe')))

# ---- 5. audit ----------------------------------------------------------------------------------
$audit = Invoke-Unmark audit --session $sid --verify --limit 1000
Check 'audit chain valid' ($audit.Json.chainValid -eq $true)
Check 'every uninstall action audited' (($audit.Json.items | Where-Object { $_.action -like 'uninstall.*' }).Count -ge 5)

# ---- cleanup of anything a failed run left behind ---------------------------------------
Remove-Item -Recurse -Force $installDir, $localData, (Join-Path $env:ProgramData 'Unmark E2E Sample') -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force $vendorKey, 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\UnmarkE2ESample' -ErrorAction SilentlyContinue

Write-Host ""
if ($script:failures -eq 0) { Write-Host "E2E: all checks passed" -ForegroundColor Green }
else { Write-Host "E2E: $script:failures check(s) failed" -ForegroundColor Red }
exit $script:failures
