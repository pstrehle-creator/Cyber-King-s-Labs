# Automated version (Vagrant)

Two VirtualBox VMs on a host-only network. `pq-provider` runs a small
post-quantum PKI (lab root CA plus server certificate, both signed with
**ML-DSA-65**, FIPS 204) and a TLS 1.3 service that accepts only
**ML-KEM-768** (FIPS 203) or hybrid **X25519MLKEM768** key exchange.
`pq-client` connects, checks the certificate chain, and saves evidence of
the handshake, plus a negative test that shows a classical-only client is refused.

| VM | IP | Role |
|---|---|---|
| pq-provider | 192.168.56.10 | ML-DSA CA, TLS 1.3 server on port 4433 (systemd `pq-tls.service`) |
| pq-client | 192.168.56.11 | Runs the handshake tests, captures a pcap |

Both VMs use Ubuntu 26.04 LTS, which includes OpenSSL 3.5. OpenSSL 3.5 supports
ML-KEM and ML-DSA natively, so you don't have to compile liboqs or oqs-provider.

## Requirements (host)
- VirtualBox 7.x
- Vagrant 2.4+
- About 2 GB of free RAM and 10 GB of disk

## Run it
```bash
vagrant up pq-provider     # builds the CA, issues the cert, starts the server
vagrant up pq-client       # runs the handshake tests and saves evidence
```
Run the tests again any time:
```bash
vagrant ssh pq-client -c "sudo /vagrant/scripts/client-handshake.sh"
```
The evidence is saved to `evidence/handshake-<timestamp>.txt` and `.pcap` on your host.

If the `bento/ubuntu-26.04` box can't be found, pick any Ubuntu 26.04 box:
`PQ_BOX=<box-name> vagrant up`.

### Without Vagrant
Make two Ubuntu 26.04 VMs in VirtualBox, give each one a host-only adapter
(vboxnet0, 192.168.56.0/24), and set the IPs shown above. Then:
1. On both VMs: `sudo bash scripts/common.sh`
2. On the provider: `sudo SHARED=/tmp/shared bash scripts/provider-setup.sh`
3. Copy `/tmp/shared/ca.crt` to the client (for example with `scp`) into `/tmp/shared/`
4. On the client: `sudo SHARED=/tmp/shared OUT=~/evidence bash scripts/client-handshake.sh`

## Expected result
```
## 1. Pure post-quantum key exchange (ML-KEM-768), cert chain verified
Peer signature type: mldsa65
Negotiated TLS1.3 group: MLKEM768
Verification: OK
Protocol: TLSv1.3
## 2. Hybrid key exchange (X25519MLKEM768, what browsers use)
Negotiated TLS1.3 group: X25519MLKEM768
Verification: OK
## 3. Negative test: classical-only client (X25519) must be refused
... SSL alert number 40 (handshake_failure)
PASS: server refused classical-only key exchange
```
To check the pcap in Wireshark, filter on `tls.handshake.type == 1`. Expand
the ClientHello key_share and look for group `0x0201` (ML-KEM-768) or `0x11ec`
(X25519MLKEM768).

## Evidence to keep for the write-up
- Screenshot of VirtualBox Manager showing both VMs running
- `evidence/handshake-*.txt` (the handshake transcript)
- A Wireshark screenshot of the ClientHello key_share with the ML-KEM group
- `openssl x509 -in /etc/pq-lab/server.crt -noout -text` showing `ML-DSA-65`

## Resume bullet (example)
> Built a two-VM VirtualBox lab in which an ML-DSA-65 certificate authority and
> a TLS 1.3 service enforce NIST post-quantum key exchange (ML-KEM-768, FIPS 203).
> Verified the handshakes and the refusal of classical-only clients with OpenSSL 3.5
> transcripts and packet captures. The build is automated with Vagrant and shell provisioning.
