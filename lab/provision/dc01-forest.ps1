# dc01 step 1 — install AD DS and create the grayskull.lab forest.
param([string]$LabNet = "10.10.10", [string]$Domain = "grayskull.lab")
$ErrorActionPreference = "Stop"
if ((Get-WmiObject Win32_ComputerSystem).DomainRole -ge 4) { Write-Host "Already a DC"; exit 0 }

Install-WindowsFeature AD-Domain-Services, DNS -IncludeManagementTools
$dsrm = ConvertTo-SecureString "Grayskull-DSRM-2026!" -AsPlainText -Force
Install-ADDSForest -DomainName $Domain -DomainNetbiosName "GRAYSKULL" `
  -SafeModeAdministratorPassword $dsrm -InstallDns -Force -NoRebootOnCompletion
Write-Host "[dc01] Forest created — rebooting (requires vagrant-reload plugin)."
