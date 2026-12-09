# Windows host version of isolate.sh.  .\isolate.ps1  or  .\isolate.ps1 -Undo
param([switch]$Undo)
$vbm = "$env:ProgramFiles\Oracle\VirtualBox\VBoxManage.exe"
$state = if ($Undo) { "on" } else { "off" }
& $vbm list runningvms | Select-String '"(grayskull-[^"]+)"' | ForEach-Object {
  $vm = $_.Matches[0].Groups[1].Value
  & $vbm controlvm $vm setlinkstate1 $state; Write-Host "${vm}: NAT link $state"
}
