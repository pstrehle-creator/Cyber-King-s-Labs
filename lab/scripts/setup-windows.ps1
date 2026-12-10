# Grayskull Lab — one-time Windows host setup.
# Run in an ELEVATED PowerShell from the repo's lab\ folder:
#
#   powershell -ExecutionPolicy Bypass -File .\scripts\setup-windows.ps1 -LabDrive D
#
# Optional: -DisableHyperV  turns off the Windows hypervisor + Memory Integrity so
#           VirtualBox runs at full speed (reboot required; breaks WSL2/Docker Desktop
#           until you turn it back on with:  bcdedit /set hypervisorlaunchtype auto).
param(
  [Parameter(Mandatory = $true)][ValidatePattern('^[A-Za-z]$')][string]$LabDrive,
  [switch]$DisableHyperV
)
$ErrorActionPreference = "Stop"
function Ok($m)   { Write-Host "  [OK]   $m" -ForegroundColor Green }
function Warn($m) { Write-Host "  [WARN] $m" -ForegroundColor Yellow }
function Bad($m)  { Write-Host "  [FAIL] $m" -ForegroundColor Red }

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
           ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Bad "Run this from an elevated (Administrator) PowerShell."; exit 1 }

Write-Host "`n== 1. Hardware checks ==" -ForegroundColor Cyan
$cs  = Get-CimInstance Win32_ComputerSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$ramGB = [math]::Round($cs.TotalPhysicalMemory / 1GB)
if ($ramGB -ge 30) { Ok "$ramGB GB RAM (full profile OK)" } else { Warn "$ramGB GB RAM - use LAB_PROFILE=web/ad/blue" }
if ($cs.HypervisorPresent) {
  Warn "Windows hypervisor is running (Hyper-V / VBS). VirtualBox will be SLOW. Re-run with -DisableHyperV."
} elseif ($cpu.VirtualizationFirmwareEnabled) {
  Ok "CPU virtualization enabled in firmware"
} else {
  Bad "VT-x/AMD-V is disabled in BIOS/UEFI. Enable it, then re-run."
}
$drive = Get-PSDrive -Name $LabDrive.ToUpper() -ErrorAction SilentlyContinue
if (-not $drive) { Bad "Drive ${LabDrive}: not found."; exit 1 }
$freeGB = [math]::Round($drive.Free / 1GB)
if ($freeGB -ge 150) { Ok "${LabDrive}: has $freeGB GB free" } else { Warn "${LabDrive}: has only $freeGB GB free (150 GB recommended)" }

Write-Host "`n== 2. Install tools (winget) ==" -ForegroundColor Cyan
$tools = @(
  @{ id = "Oracle.VirtualBox";      exe = "$env:ProgramFiles\Oracle\VirtualBox\VBoxManage.exe" },
  @{ id = "Hashicorp.Vagrant";      exe = "vagrant" },
  @{ id = "Git.Git";                exe = "git" },
  @{ id = "Python.Python.3.12";     exe = "python" }
)
foreach ($t in $tools) {
  $found = (Test-Path $t.exe) -or (Get-Command $t.exe -ErrorAction SilentlyContinue)
  if ($found) { Ok "$($t.id) already installed" }
  else {
    Write-Host "  installing $($t.id)..."
    winget install --id $t.id -e --accept-source-agreements --accept-package-agreements --silent
  }
}
# Pick up PATH changes from fresh installs in this session.
$env:Path = [Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [Environment]::GetEnvironmentVariable("Path", "User")

Write-Host "`n== 3. Put VMs and boxes on ${LabDrive}: ==" -ForegroundColor Cyan
$root     = "${LabDrive}:\Grayskull"
$vagHome  = Join-Path $root "vagrant.d"
$vmFolder = Join-Path $root "VirtualBox VMs"
New-Item -ItemType Directory -Force -Path $vagHome, $vmFolder | Out-Null
[Environment]::SetEnvironmentVariable("VAGRANT_HOME", $vagHome, "User")
$env:VAGRANT_HOME = $vagHome
Ok "VAGRANT_HOME = $vagHome  (box downloads)"
$vbm = "$env:ProgramFiles\Oracle\VirtualBox\VBoxManage.exe"
if (Test-Path $vbm) {
  & $vbm setproperty machinefolder $vmFolder
  Ok "VirtualBox machine folder = $vmFolder  (VM disks)"
} else {
  Warn "VBoxManage not found yet - reboot, then re-run this script to set the machine folder."
}

Write-Host "`n== 4. Vagrant plugin + Python deps ==" -ForegroundColor Cyan
if (Get-Command vagrant -ErrorAction SilentlyContinue) {
  vagrant plugin install vagrant-reload | Out-Null; Ok "vagrant-reload plugin"
} else { Warn "vagrant not on PATH yet - open a new terminal after reboot and run: vagrant plugin install vagrant-reload" }
if (Get-Command python -ErrorAction SilentlyContinue) {
  python -m pip install --quiet pyyaml; Ok "pyyaml"
}

if ($DisableHyperV) {
  Write-Host "`n== 5. Turn off the Windows hypervisor ==" -ForegroundColor Cyan
  bcdedit /set hypervisorlaunchtype off | Out-Null
  $hvci = "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity"
  if (Test-Path $hvci) { Set-ItemProperty -Path $hvci -Name Enabled -Value 0 }
  Ok "Hypervisor launch + Memory Integrity disabled (takes effect after reboot)"
  Warn "To undo later: bcdedit /set hypervisorlaunchtype auto  and re-enable Memory Integrity in Windows Security."
}

Write-Host "`nDone. REBOOT, then open a NEW terminal in the repo's lab\ folder and run:  vagrant up siem01`n" -ForegroundColor Cyan
