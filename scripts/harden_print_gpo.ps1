[CmdletBinding(SupportsShouldProcess)]
param(
    [switch]$DisableSpooler,
    [switch]$RestrictFirewall
)

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin -and -not $WhatIfPreference) {
    Write-Warning "Administrator privileges are required to apply changes. Re-run in an elevated PowerShell window, or pass -WhatIf to preview safely."
    return
}

Write-Host "[*] Starting SecurePrintGuard hardening..."

# 1. Event log (external exe -> wrap in ShouldProcess)
if ($PSCmdlet.ShouldProcess("Microsoft-Windows-PrintService/Operational", "Enable operational logging")) {
    wevtutil sl "Microsoft-Windows-PrintService/Operational" /e:true
}

# 2. Registry keys (native cmdlets respect -WhatIf automatically)
$pnpPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint"
if (-not (Test-Path $pnpPath)) {
    New-Item -Path $pnpPath -Force | Out-Null
}
Set-ItemProperty -Path $pnpPath -Name "RestrictDriverInstallationToAdministrators" -Type DWord -Value 1
Set-ItemProperty -Path $pnpPath -Name "NoWarningNoElevationOnInstall" -Type DWord -Value 0
Set-ItemProperty -Path $pnpPath -Name "UpdatePromptSettings" -Type DWord -Value 0

$printersPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers"
if (-not (Test-Path $printersPath)) {
    New-Item -Path $printersPath -Force | Out-Null
}
Set-ItemProperty -Path $printersPath -Name "RegisterSpoolerRemoteRpcEndPoint" -Type DWord -Value 2

Write-Host "[+] Hardening routine completed."
