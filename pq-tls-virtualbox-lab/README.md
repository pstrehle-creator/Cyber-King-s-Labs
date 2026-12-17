# Post-Quantum TLS Lab on VirtualBox

**Goal:** prove that two Linux machines can open a TLS 1.3 connection protected by NIST's
post-quantum algorithms, and that a server can refuse any client that doesn't use them.

**Result (built and tested Dec 13, 2026):**

| Test from the client VM | Key exchange | Result |
|---|---|---|
| Pure post-quantum | ML-KEM-768 | Connected, certificate verified (ML-DSA-65) |
| Hybrid | X25519 + ML-KEM-768 | Connected, certificate verified |
| Classical only | X25519 | **Refused** (TLS alert 40, handshake failure) |

![Three handshake tests from pq-client](screenshots/07-cross-vm-three-handshake-tests.png)

## Lab layout

```
Windows host running VirtualBox
│
├── pq-provider  192.168.56.10
│     Lab root CA (ML-DSA-65)
│     TLS 1.3 server on :4433, accepts ML-KEM key exchange only
│
│        ▲  host-only network 192.168.56.0/24
│        │  TLS 1.3 handshake
│
└── pq-client    192.168.56.11
      Trusts the lab CA, runs the 3 handshake tests, captures traffic (tcpdump)
```

- Both VMs: Ubuntu Server 26.04 LTS, 2 GB RAM, 2 adapters (NAT for updates, host-only for the lab)
- OpenSSL 3.5.5, which supports ML-KEM (FIPS 203) and ML-DSA (FIPS 204) out of the box,
  so there's no liboqs or oqs-provider to compile

## Key concepts

| Term | Meaning |
|---|---|
| TLS handshake | The opening messages where two machines agree on a secret key and the server proves its identity |
| ML-KEM-768 (FIPS 203) | NIST's post-quantum key exchange. Replaces X25519 for agreeing on the key |
| ML-DSA-65 (FIPS 204) | NIST's post-quantum signature. Signs the certificates |
| X25519MLKEM768 | Hybrid mode: classical and post-quantum together, which Chrome and Cloudflare use today |
| Harvest now, decrypt later | Attackers record traffic today to decrypt it once quantum computers are strong enough. Post-quantum key exchange protects traffic sent today |

## Build steps

### 1. Network and VMs
1. VirtualBox host-only network at 192.168.56.1/24, with DHCP off.
2. Install Ubuntu Server 26.04 as `pq-provider`. Adapter 1 is NAT, adapter 2 is host-only. Install OpenSSH server.
3. Give the host-only card a fixed IP with netplan (`/etc/netplan/60-hostonly.yaml`):
   ```yaml
   network:
     version: 2
     ethernets:
       enp0s8:
         dhcp4: false
         addresses: [192.168.56.10/24]
   ```
   `sudo chmod 600 /etc/netplan/60-hostonly.yaml && sudo netplan apply`
4. Make a full clone as `pq-client` with new MAC addresses, set its hostname, and set its IP to 192.168.56.11.

![Client pings provider](screenshots/06-client-ping-provider.png)

### 2. Confirm OpenSSL supports post-quantum
```bash
openssl version                                   # OpenSSL 3.5.5
openssl list -kem-algorithms | grep -i ml-kem     # ML-KEM-512/768/1024
```
![OpenSSL version](screenshots/01-provider-openssl-version.png)

### 3. Build the post-quantum PKI on pq-provider
```bash
sudo mkdir -p /etc/pq-lab && cd /etc/pq-lab
# Root CA, self-signed with ML-DSA-65
sudo openssl genpkey -algorithm ML-DSA-65 -out ca.key
sudo openssl req -x509 -new -key ca.key -days 365 -subj "/CN=PQ Lab Root CA" -out ca.crt
# Server key + CSR (IP in the SAN), signed by the CA
sudo openssl genpkey -algorithm ML-DSA-65 -out server.key
sudo openssl req -new -key server.key -subj "/CN=pq-provider" \
  -addext "subjectAltName=IP:192.168.56.10" -out server.csr
sudo openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 365 -copy_extensions copy -out server.crt
openssl verify -CAfile ca.crt server.crt          # server.crt: OK
```
Then copy the CA's **public** certificate (`ca.crt`) to pq-client. The CA private key never leaves the provider.

![CA created with ML-DSA-65](screenshots/03-ca-created-ml-dsa-65.png)
![Server certificate signed and verified](screenshots/04-server-cert-signed-verified.png)

### 4. Run the server and test from the client
On pq-provider, a TLS 1.3 server that only accepts post-quantum or hybrid key exchange:
```bash
sudo openssl s_server -accept 4433 -cert server.crt -key server.key -tls1_3 \
  -groups MLKEM768:X25519MLKEM768 -www
```
On pq-client, capture the traffic with `sudo tcpdump -i enp0s8 -w ~/pq-handshake.pcap tcp port 4433`, then:
```bash
openssl s_client -connect 192.168.56.10:4433 -groups MLKEM768       -CAfile ~/ca.crt -verify_ip 192.168.56.10 -brief </dev/null
openssl s_client -connect 192.168.56.10:4433 -groups X25519MLKEM768 -CAfile ~/ca.crt -brief </dev/null
openssl s_client -connect 192.168.56.10:4433 -groups X25519         -CAfile ~/ca.crt -brief </dev/null   # must fail
```
On the server, each refused classical client shows up as `no suitable key share`:

![Server log of refused classical clients](screenshots/14-server-log-no-suitable-key-share.png)

## Packet-level proof (Wireshark)

Filter: `tls.handshake.type == 1` (ClientHello).

| ClientHello | key_share group | Key size | Packet size |
|---|---|---|---|
| Post-quantum | MLKEM768 (0x0201 = 513) | 1,184 bytes | 1,509 bytes |
| Classical | x25519 (29) | 32 bytes | 365 bytes |

![ML-KEM-768 key share](screenshots/11-wireshark-clienthello-mlkem768-1184B.png)
![X25519 key share](screenshots/12-wireshark-clienthello-x25519-32B.png)
![Server's fatal alert to the classical client](screenshots/13-wireshark-fatal-alert-handshake-failure.png)

**Takeaway:** a post-quantum key share is about 37 times larger than a classical one. That's the main
real-world cost of post-quantum TLS: bigger handshakes, which matters for constrained devices and networks.

## Troubleshooting log

**1. SSH dropped and the provider "disappeared" at 192.168.56.106.** Before the netplan file existed,
VirtualBox DHCP gave the host-only card .106. `netplan apply` moved it to .10, which cut the SSH session
running over .106. Fix: reconnect to .10. Lesson: changing the IP you're connected over cuts your own
session, so make that change from the VM console, and turn off DHCP on the host-only network.

![SSH reset after netplan apply](screenshots/02-netplan-apply-ssh-timeout.png)

**2. scp of the capture file failed.** The first `scp` ran inside pq-client and pointed at pq-client itself,
and the file wasn't in place yet. Fix: stop tcpdump first, then run `scp` from the machine that
*receives* the file, here the Windows host.

![scp from the Windows host](screenshots/10-scp-from-windows-host-works.png)

**3. "no suitable key share" on the server.** Not a fault. It's the server correctly refusing the
X25519-only client, which is the server-side evidence for test 3.

## Automation

[`automation/`](automation/) has a Vagrantfile and provisioning scripts that build the same two VMs and
run all three tests unattended, saving a transcript and a pcap. The scripts were tested on Ubuntu 26.04
(OpenSSL 3.5.5) but haven't been run through Vagrant on VirtualBox yet.

## Skills demonstrated
- Post-quantum cryptography: ML-KEM (FIPS 203) key exchange and ML-DSA (FIPS 204) signatures in TLS 1.3
- PKI: building a root CA, CSRs, SAN extensions, chain verification
- Linux server administration: netplan static addressing, SSH, OpenSSL
- VirtualBox networking: NAT and host-only adapters, cloning
- Packet analysis: tcpdump capture, and reading Wireshark TLS handshake fields and alerts
- Positive and negative security testing, plus documented troubleshooting
