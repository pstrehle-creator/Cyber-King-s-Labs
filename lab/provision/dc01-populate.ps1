# dc01 step 2 — users, groups, deliberate misconfigurations, and audit policy.
# The misconfigurations are DELIBERATE and map to specific scenarios.
param([string]$LabNet = "10.10.10", [string]$Domain = "grayskull.lab")
$ErrorActionPreference = "Stop"

# Wait for AD Web Services after the reboot.
for ($i=0; $i -lt 30; $i++) { try { Get-ADDomain | Out-Null; break } catch { Start-Sleep 10 } }
Import-Module ActiveDirectory
$base = (Get-ADDomain).DistinguishedName

foreach ($ou in "Lab Users","Service Accounts","Workstations") {
  if (-not (Get-ADOrganizationalUnit -Filter "Name -eq '$ou'")) { New-ADOrganizationalUnit -Name $ou -Path $base }
}

function Add-LabUser($sam, $name, $pw, $ou, [switch]$Admin) {
  if (Get-ADUser -Filter "SamAccountName -eq '$sam'") { return }
  New-ADUser -SamAccountName $sam -Name $name -UserPrincipalName "$sam@$Domain" `
    -Path "OU=$ou,$base" -AccountPassword (ConvertTo-SecureString $pw -AsPlainText -Force) `
    -Enabled $true -PasswordNeverExpires $true
  if ($Admin) { Add-ADGroupMember "Domain Admins" $sam }
}

# Regular staff (theme: Masters of the Universe)
Add-LabUser "adam.prince"  "Adam Prince"  "Eternia#Pr1nce!" "Lab Users"
Add-LabUser "teela.guard"  "Teela Guard"  "Welcome2026!"    "Lab Users"   # Scenario 03: password spray
Add-LabUser "duncan.arms"  "Duncan Arms"  "Welcome2026!"    "Lab Users"   # Scenario 03: password spray
Add-LabUser "orko.helpdesk" "Orko Helpdesk" "M@gicHat-77x!" "Lab Users"
Add-LabUser "skeletor.da"  "Skeletor Admin" "Sn@keMountain!Lab2026" "Lab Users" -Admin

# Scenario 04: service account with an SPN and a weak password (Kerberoastable)
Add-LabUser "svc_sql" "SQL Service" "Castle123!" "Service Accounts"
setspn -S MSSQLSvc/dc01.$($Domain):1433 GRAYSKULL\svc_sql | Out-Null

# Scenario 04b: account with Kerberos pre-auth disabled (AS-REP roastable)
Add-LabUser "beast.man" "Beast Man" "Jungle2026" "Lab Users"
Set-ADAccountControl beast.man -DoesNotRequirePreAuth $true

# Audit policy so blue-team scenarios have the right events
# 4624/4625 logon, 4768/4769 Kerberos, 4720 user created, 4732 group change, 4688 process
auditpol /set /category:"Account Logon" /success:enable /failure:enable | Out-Null
auditpol /set /category:"Logon/Logoff"  /success:enable /failure:enable | Out-Null
auditpol /set /category:"Account Management" /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"Process Creation" /success:enable | Out-Null
reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f | Out-Null

Write-Host "[dc01] Domain populated."
