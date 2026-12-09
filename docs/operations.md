# Operations guide

This guide covers installing, configuring and running Mirage on a Linux host, and how to verify, rotate and troubleshoot it.

> **Status.** The commands in this guide follow the code and its tests, but the live parts have **not yet been exercised on a real Linux deployment**: packet capture, firewall changes, `chattr`, systemd sandboxing and the shell scripts. Walk through [Safe deployment walkthrough](#safe-deployment-walkthrough) in a disposable VM first, and report anything that differs.

## 1. Requirements

| | |
|---|---|
| OS | Linux with systemd (Fedora/RHEL and Debian/Ubuntu are the intended targets) |
| Python | ≥ 3.10, no third-party packages |
| Tools | `openssl`; `tcpdump` (SYN sensor); `iptables` and `ip6tables` (or `firewalld`) for enforcement; `e2fsprogs` (`chattr`) for append-only logs |
| Privileges | root (see [Privileges](#7-privileges)) |

Install the tools:

```bash
# Fedora / RHEL
sudo dnf install -y python3 python3-pip openssl tcpdump iptables-nft e2fsprogs
# Debian / Ubuntu
sudo apt install -y python3 python3-pip openssl tcpdump iptables e2fsprogs
```

## 2. Install

```bash
git clone https://github.com/Quantumcluse/mirage-adaptive-deception-honeypot.git
cd mirage-adaptive-deception-honeypot
sudo ./scripts/install.sh
```

`install.sh` checks the prerequisites and then asks before each step:

- installing the package with pip
- creating `/etc/mirage` with the example config
- preparing `/var/lib/mirage` (`harden.sh`)
- installing the systemd unit

It **never** enables or starts the service, creates keys or changes the firewall. Use `--yes` only in automated, disposable environments.

Manual equivalent: `sudo python3 -m pip install .`, then copy `config/mirage.conf.example` to `/etc/mirage/mirage.conf` and `deploy/mirage.service` to `/etc/systemd/system/`.

## 3. Initialize the PKI

The checkpoint-signing key needs a certificate from a CA that verifiers trust.

### Option A: single host (labs, small deployments)

```bash
sudo ./scripts/setup_pki.sh [sensor-name]
```

This creates a passphrase-protected EC P-384 CA in `/root/mirage-ca`, issues the signing key and certificate into `/etc/mirage/pki`, and runs `mirage pki check`. Afterwards, **move `/root/mirage-ca` off the host**; it is only needed to issue, rotate or revoke.

### Option B: offline CA with the CSR workflow (recommended)

```bash
# CA machine (offline)
mirage pki init-ca --ca-dir ~/mirage-ca                 # prompts for the CA passphrase
# Sensor
sudo mirage pki request --name sensor01                 # writes signing.key.new + signing.csr
# copy /etc/mirage/pki/signing.csr to the CA machine, then:
mirage pki sign --ca-dir ~/mirage-ca --csr signing.csr --out sensor01.crt --name sensor01
# copy sensor01.crt, ~/mirage-ca/ca.crt and ~/mirage-ca/crl.pem back to the sensor, then:
sudo mirage pki install --pki-dir /etc/mirage/pki --cert sensor01.crt --ca-cert ca.crt --crl crl.pem
sudo mirage pki check --pki-dir /etc/mirage/pki --log-dir /var/lib/mirage
```

**Passphrases** are prompted for. For automation, put the passphrase in an environment variable and pass its *name*: `--passphrase-env VAR`. Never put a passphrase on the command line.

`pki check` must print no `ERROR`. It verifies:

- the key permissions (owner only)
- that the key and certificate match
- that the key isn't inside the evidence directory
- the chain to the CA, plus key usage and CA:FALSE
- that the certificate isn't revoked or expired, with a warning `cert_warn_days` before expiry

### Files

| Where | File | Secret? |
|---|---|---|
| CA machine | `ca.key` | **Yes**: encrypted, keep offline, back up securely |
| Sensor `/etc/mirage/pki` | `signing.key` (0400) | **Yes**: never copy off the sensor |
| Sensor | `signing.crt`, `ca.crt`, `crl.pem`, `certs/<sha256>.crt` | No: verifiers need `ca.crt`, `crl.pem` and `certs/` |

### Renewal and rotation

Signing certificates are valid for 365 days by default. Mirage warns in the log and the health report `cert_warn_days` (30) before expiry, and **refuses to start with an expired certificate**. To rotate:

```bash
sudo mirage pki rotate --ca-dir <ca> --pki-dir /etc/mirage/pki   # single host
# or request → sign → install as in Option B
sudo systemctl restart mirage
```

The old certificate stays in `certs/`, so older checkpoints keep verifying. The old private key is deleted.

### Revocation and CRL refresh

```bash
mirage pki revoke --ca-dir <ca> --cert <certificate> --reason keyCompromise
mirage pki crl --ca-dir <ca> --publish-to /etc/mirage/pki      # also copy to verifiers
```

The CRL is valid for 30 days by default (`init-ca --crl-days N`). **Refresh it before it expires.** With an expired CRL, the startup check fails and `mirage verify` warns that revocation can't be checked. For an offline CA, choose a CRL period that matches how often you can reach it, and put the refresh in your calendar.

## 4. Configure

Edit `/etc/mirage/mirage.conf`; every option is documented in [`config/mirage.conf.example`](../config/mirage.conf.example). Before going live, the important settings are:

```ini
[ips]
live = false                       # first run in dry-run
safe = 127.0.0.1 ::1 192.0.2.10    # ADD YOUR MANAGEMENT ADDRESS(ES)

[credentials]
mode = hmac                        # or "length" to store no fingerprints at all

[vault]
checkpoint_mirror = /var/lib/mirage-anchor/checkpoints.mirror   # ideally another disk/host
checkpoint_syslog = true
```

- **Persistent credential key.** Create it with `sudo mirage credential-key /etc/mirage/credential.key` and set `key_file` to that path.
- **Mirror directory.** If you use a mirror, create the directory and add it to `ReadWritePaths=` in the systemd unit.
- **Overrides.** Command-line options (`--live`, `--safe`, `--bind`, …) override the file.
- **Validation.** Unknown keys or invalid values stop the daemon with a clear error.

## 5. Prepare the evidence directory

```bash
sudo ./scripts/harden.sh
```

This creates `/var/lib/mirage` (0700) and `archive/`, owner-only log files, and sets `chattr +a` (append-only) on the log and checkpoints. The systemd unit withholds `CAP_LINUX_IMMUTABLE`, so the daemon itself can't remove the flag.

## 6. Run

### First: dry-run in the foreground

```bash
sudo mirage run --config /etc/mirage/mirage.conf
```

Watch the console: each event shows the source, the type and the score. When a source would be blocked, you will see `[dry-run] iptables -A MIRAGE -s … -j DROP`, or an `ips_skip` explaining why it wasn't. Stop with `Ctrl+C`; a final checkpoint is written.

### Then: as a service

```bash
sudoedit /etc/mirage/mirage.conf          # live = true once dry-run looked right
sudo systemctl enable --now mirage
sudo systemctl status mirage
sudo journalctl -u mirage -f
```

The unit runs `mirage pki check` before starting, so it refuses to start with a bad signing identity. On stop (`SIGTERM`, 60 s timeout) it:

- closes the decoys
- drains events
- removes **all** its firewall rules
- writes a final signed checkpoint

## 7. Privileges

| Need | Why |
|---|---|
| `CAP_NET_RAW` | `tcpdump` packet capture |
| `CAP_NET_ADMIN` | `iptables`, `ip6tables` and `firewall-cmd` changes |
| `CAP_SETUID`, `CAP_SETGID` | `tcpdump` drops to its own user after opening the capture |
| `CAP_NET_BIND_SERVICE` | Only if you configure decoy ports below 1024 |

The unit's `CapabilityBoundingSet` contains exactly these. It also uses `NoNewPrivileges`, `ProtectSystem=strict` (writable only `/var/lib/mirage` and `/run/mirage`), `ProtectHome`, `PrivateTmp`, address-family and namespace restrictions, and `MemoryDenyWriteExecute`.

**Without the sensor.** Running with `[sensor] mode = off` and `live = false` needs no capabilities at all, apart from writing the evidence directory.

## 8. Firewall safety and rollback

- **Dry-run by default.** Nothing is changed until `live = true` or `--live`.
- **Never blocked:**
  - your `safe` list
  - loopback, link-local, multicast and reserved addresses
  - the host's gateways and DNS resolvers (`protect_infrastructure`)
  - sources that never completed a handshake (unless `syn_block_ttl > 0`)
- **Containment.** `max_blocks` caps the number of rules. All `iptables` rules live in the dedicated `MIRAGE` chain, so your own rules are never edited.

**Rollback.**

- A clean stop removes every rule and the chain, and the next start flushes leftovers from a crash.
- To clean up by hand (for example, after `kill -9` without a restart):

  ```bash
  sudo ./scripts/firewall_rollback.sh
  ```

  It refuses to run while the service is active, **lists** the `MIRAGE` chains and matching `firewalld` rich rules, and removes them only after you confirm.
- Manual equivalent for `iptables`, repeated with `ip6tables`:

  ```bash
  sudo iptables -D INPUT -j MIRAGE; sudo iptables -F MIRAGE; sudo iptables -X MIRAGE
  ```

**Locked out?** From the console (not SSH), run `sudo systemctl stop mirage`, which removes all rules. Then add your address to `safe`.

## 9. Health checks

```bash
sudo mirage health                     # exit 0 ok, 1 degraded, 2 failed / stale / stopped
sudo cat /run/mirage/health.json       # full component report
```

| Status | Meaning |
|---|---|
| `degraded` | Sensor not running (see `components.sensor.last_error`), dropped events under load, failed firewall commands, or a certificate expiring soon |
| `failed` | Stopped or fatal error. A file older than 30 s is also treated as failed, which catches a hung daemon. |

Example monitoring hook:

```bash
*/5 * * * * root /usr/local/bin/mirage health >/dev/null || logger -p auth.warning "mirage unhealthy"
```

## 10. Verify the evidence

On the sensor:

```bash
sudo mirage verify /var/lib/mirage/events.jsonl --pki-dir /etc/mirage/pki \
     --anchor /var/lib/mirage-anchor/checkpoints.mirror
```

On an analysis machine, with copies of `ca.crt`, `crl.pem` and `certs/`, but **no keys**:

```bash
mirage verify events.jsonl --ca ca.crt --certs certs/ --crl crl.pem --anchor checkpoints.mirror --strict
```

To use the journal as an anchor:

```bash
journalctl -t mirage-checkpoint -o cat > anchor.txt
mirage verify … --anchor anchor.txt
```

`VERIFY: OK (N records, M signed checkpoints)` means every record is chained and covered as reported. Warnings explain anything that isn't covered, such as unsigned tail records or a missing CRL. With `--strict`, unsigned records are a failure. Exit code 0 means OK; 1 means a failure.

## 11. Archive and rotate the evidence

```bash
sudo systemctl stop mirage
sudo ./scripts/seal.sh            # prompts for an archive passphrase
sudo systemctl start mirage
```

`seal.sh` lifts the append-only flag, runs `mirage archive seal --rotate` and always restores the flag. The seal itself:

1. writes `/var/lib/mirage/archive/mirage-<UTC time>.marc`
2. re-opens and checks it
3. appends its SHA-256 and the final chain head to `archive/INDEX`
4. only then truncates the live files

The next start begins a new chain.

```bash
mirage archive verify mirage-<time>.marc             # authenticity only (MAC)
mirage archive open mirage-<time>.marc --out case/   # authenticate, decrypt, extract safely
mirage verify case/events.jsonl --ca ca.crt --certs certs/ --crl crl.pem
```

Keep the archive passphrase in a password manager. A lost passphrase can't be recovered.

## 12. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `signing key ... is accessible by group/other` | `sudo chmod 400 /etc/mirage/pki/signing.key` |
| `signing key must not be stored in the evidence log directory` | Keep `pki_dir` outside the directory of `log_file` |
| `certificate does not verify ...: CRL has expired` | Refresh the CRL (`mirage pki crl --publish-to`) |
| `certificate ... has expired` / `revoked` | Rotate: `mirage pki rotate` or the CSR workflow |
| `line N: hash chain broken; refusing to append` (or `unreadable record without recovery marker`) | The log was modified. Preserve it (copy it off-host), investigate with `mirage verify`, then seal or move it aside to start a new chain. |
| `checkpoint file is ahead of the log (log truncated?)` | The log was truncated after signing; treat it as tampering, preserve and investigate |
| `... is in use by another Mirage process` | A second instance is running (`systemctl status mirage`, `pgrep -a mirage`) |
| Health `degraded`: `sensor unavailable: tcpdump not found` | Install `tcpdump`, or set `[sensor] mode = off` |
| Health `degraded`: `sensor ...: You don't have permission` | Run as root or under the unit, which keeps `CAP_NET_RAW` |
| `no decoy listener could be started` | Ports already in use (`ss -ltnp`) or invalid `bind` addresses |
| `firewall command(s) failed` in health | Check `journalctl -u mirage` for the `iptables` error. Common causes: the iptables backend is missing, or nftables-only systems without `iptables-nft`. |
| Blocks never happen | Check the `ips_skip` reasons in the log: `safe-listed` (also covers discovered gateways and resolvers), `loopback`, `link-local`, `unverified (SYN-only evidence can be spoofed)`. Also look for `block limit (N) reached` in the journal (`max_blocks`). |
| `seal.sh: the mirage service is running` | Stop the service first; the daemon holds the chain head |
| `chattr: Operation not supported` | The file system doesn't support append-only attributes (for example tmpfs or some network file systems); use ext4 or xfs |
| `authentication failed` when opening an archive | Wrong passphrase, or the archive was modified; nothing was decrypted |

Debug logging: `sudo mirage run --log-level DEBUG`.

## 13. Safe deployment walkthrough

Do this in an **isolated lab**: two VMs on a host-only network that you own. Do not expose the decoys to the internet until you have completed it.

1. **Localhost demo** on the Mirage VM, without root: `mirage demo`. Expect `verified True` and `plaintext_passwords_in_log 0`.
2. **Install and set up the PKI**: `sudo ./scripts/install.sh`, then `sudo ./scripts/setup_pki.sh`, then `sudo mirage pki check`.
3. **Configure** `safe` with the address you administer the VM from; keep `live = false`.
4. **Dry-run with the sensor:** `sudo mirage run`. Check `sudo mirage health` in another terminal: expect `OK`, and the sensor `running`.
5. **Synthetic traffic from the second VM**, against a private address only:

   ```bash
   mirage lab-traffic 192.168.56.10 --i-own-this-lab     # or: ./scripts/demo_attack.sh 192.168.56.10 synthetic
   ```

   Expect the score to climb to `BRUTE_FORCE` and a `[dry-run] iptables -A MIRAGE -s <attacker VM> -j DROP` line.
6. **Go live** (`live = true`) and repeat step 5. Check `sudo iptables -S MIRAGE` on the Mirage VM. From the attacker VM, `curl http://192.168.56.10:8080/` should time out.
7. **Stop and roll back:** `sudo systemctl stop mirage` (or `Ctrl+C`). Check that `sudo iptables -S MIRAGE` now fails (the chain is gone) and the attacker can connect again. Also try `sudo ./scripts/firewall_rollback.sh`, which should report nothing to do.
8. **Verify the evidence:** `sudo mirage verify --strict --anchor <mirror>`. Expect `OK`. Then change one byte of a copy of the log and verify the copy: expect `TAMPERED`.
9. **Archive:** `sudo ./scripts/seal.sh`, then `mirage archive open` on another machine, then `mirage verify`.
10. **Service mode:** `sudo systemctl enable --now mirage`. Reboot, then check `mirage health` and `systemd-analyze security mirage`.

Only after all ten steps behave as described should you consider exposing the decoys to real traffic. Keep in mind the [legal and privacy points](../README.md#captured-credentials).
