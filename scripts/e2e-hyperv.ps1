#Requires -RunAsAdministrator
#Requires -Modules Hyper-V
<#
.SYNOPSIS
    Runs scripts/e2e.ps1 inside a disposable Hyper-V VM over PowerShell Direct:
    checkpoint -> copy binaries -> run -> collect logs -> revert to the checkpoint.

.EXAMPLE
    .\scripts\e2e-hyperv.ps1 -VMName Win11-E2E -Credential (Get-Credential) -BinDir .\build\x64-release\bin
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $VMName,
    [Parameter(Mandatory)] [pscredential] $Credential,
    [Parameter(Mandatory)] [string] $BinDir,
    [ValidateSet('Local', 'Service')] [string] $Mode = 'Local',
    [string] $ResultsDir = (Join-Path $PSScriptRoot "..\build\e2e-results\$(Get-Date -Format yyyyMMdd-HHmmss)"),
    [switch] $KeepVMState
)

$ErrorActionPreference = 'Stop'
$checkpoint = "unmark-e2e-$(Get-Date -Format yyyyMMddHHmmss)"
$vm = Get-VM -Name $VMName
if ($vm.State -ne 'Running') { Start-VM -Name $VMName; Start-Sleep -Seconds 20 }
Checkpoint-VM -Name $VMName -SnapshotName $checkpoint

$session = New-PSSession -VMName $VMName -Credential $Credential
try {
    Invoke-Command -Session $session { New-Item -ItemType Directory -Force C:\unmark-e2e\bin | Out-Null }
    Copy-Item -ToSession $session -Path (Join-Path $BinDir '*.exe') -Destination C:\unmark-e2e\bin
    Copy-Item -ToSession $session -Path (Join-Path $PSScriptRoot 'e2e.ps1') -Destination C:\unmark-e2e\
    if ($Mode -eq 'Service') {
        Invoke-Command -Session $session {
            New-Item -ItemType Directory -Force 'C:\Program Files\Unmark' | Out-Null
            Copy-Item C:\unmark-e2e\bin\unmark-service.exe, C:\unmark-e2e\bin\unmark.exe 'C:\Program Files\Unmark\'
            & 'C:\Program Files\Unmark\unmark-service.exe' --install
        }
    }
    $exit = Invoke-Command -Session $session -ArgumentList $Mode {
        param($mode)
        Set-ExecutionPolicy -Scope Process Bypass -Force
        & C:\unmark-e2e\e2e.ps1 -BinDir C:\unmark-e2e\bin -Mode $mode *>&1 | Tee-Object C:\unmark-e2e\e2e.log
        $LASTEXITCODE
    }
    New-Item -ItemType Directory -Force $ResultsDir | Out-Null
    Copy-Item -FromSession $session -Path C:\unmark-e2e\e2e.log -Destination $ResultsDir
    Invoke-Command -Session $session { Compress-Archive -Force -Path C:\ProgramData\Unmark\logs, C:\ProgramData\Unmark\dumps -DestinationPath C:\unmark-e2e\service-diag.zip -ErrorAction SilentlyContinue }
    Copy-Item -FromSession $session -Path C:\unmark-e2e\service-diag.zip -Destination $ResultsDir -ErrorAction SilentlyContinue
    Write-Host "results in $ResultsDir (failed checks: $exit)"
}
finally {
    Remove-PSSession $session
    if (-not $KeepVMState) {
        Restore-VMSnapshot -VMName $VMName -Name $checkpoint -Confirm:$false
        Remove-VMSnapshot -VMName $VMName -Name $checkpoint
    }
}
exit $exit
