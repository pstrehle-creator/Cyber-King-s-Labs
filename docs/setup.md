# Setup Guide — building Grayskull Lab

## Host requirements
| | Minimum (`web` / `blue` profile) | Recommended (`full`) |
|---|---|---|
| RAM | 16 GB | 32 GB+ |
| CPU | 4 cores, VT-x/AMD-V enabled in BIOS | 8+ cores |
| Disk | 60 GB free (SSD) | 150 GB free (SSD) |
| Software | VirtualBox 7.x, Vagrant 2.4+, Git, Python 3 | same |

> **Windows hosts:** turn off Hyper-V / Core Isolation (Memory Integrity), or VirtualBox runs
> in slow "turtle" mode: `bcdedit /set hypervisorlaunchtype off`, then reboot.

> **Linux / macOS hosts:** VirtualBox 7 only allows host-only networks in `192.168.56.0/21`
> by default. Allow the lab range once:
> ```bash
> sudo mkdir -p /etc/vbox && echo "* 10.10.10.0/24" | sudo tee -a /etc/vbox/networks.conf
> ```

## Windows 11 host: one-time setup
From an **elevated** PowerShell in the repo's `lab\` folder (replace `D` with your big drive):
```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\setup-windows.ps1 -LabDrive D -DisableHyperV
```
This checks your hardware, installs VirtualBox/Vagrant/Git/Python with winget, puts box downloads
and VM disks on that drive, installs `vagrant-reload`, and (with `-DisableHyperV`) turns off the
Windows hypervisor so VirtualBox runs at full speed. Reboot afterwards.

## Profiles
| Profile | VMs | RAM | Use for |
|---|---|---|---|
| `full` | all 5 | ~20 GB | everything |
| `ad` | siem01, dc01, ws01, kali | ~18 GB | scenarios 01, 04 |
| `web` | siem01, web01, kali | ~12 GB | web scenarios |
| `blue` | siem01, dc01, web01 | ~12 GB | generating telemetry for hunting |

## Build
```bash
cd lab
vagrant plugin install vagrant-reload   # Vagrant also prompts for this automatically
vagrant up                              # first build downloads ~25 GB of boxes
vagrant status
```
Build order is siem01 → dc01 → ws01 → web01 → kali, so the DC exists before ws01 joins
and the SIEM exists before agents enroll.

## Access
| What | Where | Credentials |
|---|---|---|
| Kali GUI | VirtualBox window | `vagrant` / `vagrant` |
| Wazuh dashboard | https://10.10.10.40 | `admin` / see `lab/wazuh-creds.txt` |
| DVWA | http://10.10.10.30:8080 | `admin` / `password` |
| Juice Shop | http://10.10.10.30:3000 | register an account |
| Lab admin (Vagrant) | all VMs | `vagrant` / `vagrant` |

Starting credentials for the scenarios are deliberately **not** listed. Finding them is part of the labs.

## Isolate, snapshot, reset
```bash
./scripts/isolate.sh                 # disconnect NAT (internet) on all lab VMs
vagrant snapshot save clean          # baseline before you start attacking
vagrant snapshot restore clean       # reset after a scenario
./scripts/isolate.sh undo            # reconnect NAT for updates
```

## Troubleshooting
- **ws01 fails to join the domain:** dc01 wasn't ready. Run `vagrant provision ws01`.
- **Wazuh agents show "never connected":** check siem01 is up, then `vagrant provision <vm>`.
- **WinRM timeouts on first boot:** Windows boxes are slow on first start. Run `vagrant up <vm>` again; provisioning is idempotent.
