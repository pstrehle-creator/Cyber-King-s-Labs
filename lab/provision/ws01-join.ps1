# ws01 — point DNS at dc01 and join grayskull.lab
param([string]$LabNet = "10.10.10", [string]$Domain = "grayskull.lab")
$ErrorActionPreference = "Stop"
if ((Get-WmiObject Win32_ComputerSystem).PartOfDomain) { Write-Host "Already joined"; exit 0 }

$nic = Get-NetIPAddress -IPAddress "$LabNet.*" | Select-Object -First 1
Set-DnsClientServerAddress -InterfaceIndex $nic.InterfaceIndex -ServerAddresses "$LabNet.20"

$cred = New-Object PSCredential("GRAYSKULL\vagrant", (ConvertTo-SecureString "vagrant" -AsPlainText -Force))
Add-Computer -DomainName $Domain -Credential $cred -OUPath "OU=Workstations,DC=grayskull,DC=lab" -Force
Write-Host "[ws01] Joined $Domain — rebooting."
