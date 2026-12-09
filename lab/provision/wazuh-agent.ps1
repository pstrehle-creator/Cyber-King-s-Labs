# Enroll a Windows target with the Wazuh manager on siem01, and install Sysmon
# so the blue-team scenarios have process/network telemetry.
param([string]$LabNet = "10.10.10", [string]$Name = $env:COMPUTERNAME)
$ErrorActionPreference = "Stop"
$ver = "4.9.2-1"

if (-not (Get-Service WazuhSvc -ErrorAction SilentlyContinue)) {
  $msi = "$env:TEMP\wazuh-agent.msi"
  Invoke-WebRequest "https://packages.wazuh.com/4.x/windows/wazuh-agent-$ver.msi" -OutFile $msi
  Start-Process msiexec.exe -Wait -ArgumentList "/i `"$msi`" /q WAZUH_MANAGER=$LabNet.40 WAZUH_AGENT_NAME=$Name"
  Start-Service WazuhSvc
}

if (-not (Get-Service Sysmon64 -ErrorAction SilentlyContinue)) {
  $d = "$env:TEMP\sysmon"; New-Item -ItemType Directory -Force $d | Out-Null
  Invoke-WebRequest "https://download.sysinternals.com/files/Sysmon.zip" -OutFile "$d\Sysmon.zip"
  Expand-Archive "$d\Sysmon.zip" $d -Force
  Invoke-WebRequest "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml" -OutFile "$d\config.xml"
  & "$d\Sysmon64.exe" -accepteula -i "$d\config.xml"
}

# Forward Sysmon + Security logs to Wazuh.
$conf = "C:\Program Files (x86)\ossec-agent\ossec.conf"
if (-not (Select-String -Path $conf -Pattern "Sysmon/Operational" -Quiet)) {
  $block = @"
<ossec_config>
  <localfile><location>Microsoft-Windows-Sysmon/Operational</location><log_format>eventchannel</log_format></localfile>
  <localfile><location>Microsoft-Windows-PowerShell/Operational</location><log_format>eventchannel</log_format></localfile>
</ossec_config>
"@
  Add-Content -Path $conf -Value $block
  Restart-Service WazuhSvc
}
