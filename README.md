# Project Mirage

[![tests](https://github.com/Quantumcluse/mirage-adaptive-deception-honeypot/actions/workflows/tests.yml/badge.svg)](https://github.com/Quantumcluse/mirage-adaptive-deception-honeypot/actions/workflows/tests.yml) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white) ![Platform: Linux](https://img.shields.io/badge/platform-Linux-FCC624?logo=linux&logoColor=black) [![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**Adaptive Deception Honeypot & Attacker Profiler**

An adaptive network deception and intrusion prevention system featuring decoy services, behavioral attacker profiling, adaptive tarpitting, and cryptographic forensic logging.

Mirage is a single asynchronous Python daemon for Linux:

- It runs **decoy services** (SSH, FTP, Telnet, HTTP) that have no legitimate users, so any connection to them is suspicious by definition.
- It **passively watches SYN probes** against the rest of the host and scores every source address with a **behavioral profile**.
- It **slows down** sources as they look more hostile, then **blocks** them with a timed firewall rule. It blocks only sources it can attribute reliably, and never its own infrastructure.
- It records every application-level event in a **hash-chained evidence log** whose head is regularly signed with a **certificate-bound key from its own PKI**, so the evidence can be verified offline.

> [!WARNING]
> Mirage is a defensive research tool. Deploy it only on hosts and networks you own or are explicitly authorized to monitor. Decoys receive login attempts; Mirage never stores submitted passwords in clear text (see [Captured credentials](#captured-credentials)), but use only synthetic credentials in tests and read [Security considerations](#security-considerations-and-limitations) before exposing it to real traffic.

---

## Contents

- [Quick start (localhost, no root)](#quick-start-localhost-no-root)
- [Key features](#key-features)
- [Architecture](#architecture)
- [Behavioral threat profiling](#behavioral-threat-profiling)
- [Adaptive deception and intrusion prevention](#adaptive-deception-and-intrusion-prevention)
- [Evidence integrity](#evidence-integrity)
- [Installation and deployment](#installation-and-deployment)
- [Command reference](#command-reference)
- [Testing](#testing)
- [What has been verified where](#what-has-been-verified-where)
- [Security considerations and limitations](#security-considerations-and-limitations)
- [Project structure](#project-structure)
- [Roadmap](#roadmap)
- [License](#license)

More detail: [docs/architecture.md](docs/architecture.md) (design, data formats, trade-offs) and [docs/operations.md](docs/operations.md) (deployment, PKI, firewall rollback, health, troubleshooting).

## Quick start (localhost, no root)

Requires Python ≥ 3.10 and the `openssl` command. Works on Linux, macOS and Windows.

```bash
git clone https://github.com/Quantumcluse/mirage-adaptive-deception-honeypot.git
cd mirage-adaptive-deception-honeypot
python3 -m pip install .        # no third-party dependencies
mirage demo                     # or: ./scripts/demo_localhost.sh
```

`mirage demo` runs the whole system in one unprivileged process:

1. Creates a throwaway CA and signing certificate in a temporary directory.
2. Starts the decoys on `127.0.0.1` (random free ports) in dry-run mode without packet capture.
3. Sends synthetic traffic: a benign visit, a tool probe (`sqlmap` User-Agent, `libssh` banner) and twelve password guesses with made-up passwords.
4. Stops gracefully and verifies the evidence with `--strict` against an external anchor file.
5. Seals the evidence into an authenticated archive, re-opens it, and confirms that no synthetic password appears anywhere in the log.

**It never changes firewall rules and sends no traffic off the host.** Loopback is never blocked, so the demo shows the `BRUTE_FORCE` decision as an `ips_skip` record (reason `loopback`) rather than a `DROP` rule. Seeing a real block needs a second machine; see [docs/operations.md](docs/operations.md#safe-deployment-walkthrough).

## Key features

| Capability | Implementation |
|---|---|
| Decoy services | SSH, FTP, Telnet and HTTP emulations on `asyncio`, dual-stack (IPv4 and IPv6). They send static text only and never interpret client input. Sessions are bounded by line length, command count, read and session timeouts, and global and per-source session caps. |
| Credential handling | Passwords become a keyed HMAC-SHA256 fingerprint plus length, or length only. Usernames can be fingerprinted too. Attacker-supplied text is control-character escaped. |
| Passive SYN sensor | `tcpdump` BPF filter for inbound SYN-only packets (IPv4 and IPv6) on non-decoy ports, supervised with restart backoff and health reporting |
| Behavioral profiler | Six-feature logistic score with attack labels. Memory is bounded: LRU and idle expiry, fixed-size per-source state. |
| Adaptive tarpit | Decoy replies are delayed by `2.5 s × score` |
| Intrusion prevention | Timed `DROP` rules via `iptables`/`ip6tables` (`MIRAGE` chain) or `firewalld`. Repeat offenders get escalating ban times. **Dry-run by default.** |
| Blocking safety | Attribution policy (handshake required), safe and ignore lists, protected address classes, auto-protected gateways and DNS resolvers, `max_blocks` cap, command result checks, rollback on stop |
| Tamper-evident log | SHA-256 hash chain; crash-safe (fsync, torn-record recovery, writer lock); refuses to extend a broken chain |
| Signed checkpoints | Chained, certificate-bound ECDSA (or RSA) signatures over the chain head. Written by count, by time and at shutdown; optionally mirrored to a file and syslog. |
| PKI | `mirage pki`: EC P-384 root CA, CSR workflow, key usage and SAN extensions, expiry and revocation (CRL), rotation that keeps old certificates verifiable, key-permission checks |
| Offline verifier | `mirage verify`: chain, signatures, certificate trust at signing time, revocation, external anchors, `--strict` mode for unsigned tails |
| Authenticated archives | `mirage archive`: AES-256-CTR plus HMAC-SHA256 (encrypt-then-MAC). Authenticated before decryption; safe extraction. |
| Operations | INI configuration, systemd unit with a minimal capability set, health file plus `mirage health`, install, hardening and rollback scripts |

## Architecture

```
                 ┌───────────────────────────── mirage run (asyncio) ─────────────────────────────┐
  TCP connect ──►│ decoys  SSH FTP Telnet HTTP  (tarpit = 2.5 s × score, session limits)          │
                 │    │ connect / auth (redacted) / fingerprint                                     │
  SYN probes ───►│ sensor  tcpdump (supervised)  ── syn ──┐                                         │
                 │    ▼                                   ▼                                         │
                 │  bounded asyncio.Queue  ──►  handle():  ignore? → vault.append (non-SYN)        │
                 │                                         → profiler.update → score, label       │
                 │                                         → score ≥ block threshold?             │
                 │                                             attribution + protection policy     │
                 │                                             ├─ block → ips (timed DROP) + ips_block record
                 │                                             └─ skip  → one ips_skip record      │
                 │  reaper: expire blocks/profiles, time-based checkpoints, certificate expiry     │
                 │  health: /run/mirage/health.json                                                │
                 └─────────────────────────────────────────────────────────────────────────────────┘
  Evidence: events.jsonl (hash chain) + events.jsonl.checkpoints (signed) [+ mirror / syslog anchor]
  Offline:  mirage verify · mirage pki · mirage archive
```

| Module | Responsibility |
|---|---|
| [`cli.py`](src/mirage/cli.py) | `mirage` command and subcommands |
| [`config.py`](src/mirage/config.py) | INI configuration, strict validation |
| [`daemon.py`](src/mirage/daemon.py) | Orchestrator: lifecycle, event handling, enforcement policy, health |
| [`decoys.py`](src/mirage/decoys.py) | Decoy protocol handlers, session limits |
| [`redact.py`](src/mirage/redact.py) | Credential fingerprints, input sanitizing |
| [`sensor.py`](src/mirage/sensor.py) | Supervised `tcpdump` SYN sensor |
| [`profiler.py`](src/mirage/profiler.py) | Bounded per-source state, features, scoring |
| [`ips.py`](src/mirage/ips.py) | Firewall enforcement, protection, rollback |
| [`netutil.py`](src/mirage/netutil.py) | IPv4/IPv6 parsing and normalization |
| [`vault.py`](src/mirage/vault.py) | Hash-chained log, recovery, checkpoint scheduling, anchors |
| [`checkpoint.py`](src/mirage/checkpoint.py) | Checkpoint format, signing, signature checks |
| [`pki.py`](src/mirage/pki.py) | CA, issuance, rotation, revocation, identity checks |
| [`verify.py`](src/mirage/verify.py) | Offline verifier |
| [`archive.py`](src/mirage/archive.py) | Authenticated encrypted archives |
| [`health.py`](src/mirage/health.py) | Health file writing and checking |
| [`demo.py`](src/mirage/demo.py) | Localhost demo and lab traffic client |

## Behavioral threat profiling

Each source gets a profile holding recent timestamps, contacted ports, password fingerprints, tool signatures and the authentication count. Six features in [0, 1] feed a logistic score:

| Feature | Signal | Weight |
|---|---|---|
| `rate` | Events in the last 10 s ÷ 15 | 1.6 |
| `ports` | Distinct ports contacted ÷ 10 | 2.0 |
| `auth` | Credential submissions ÷ 10 | 1.8 |
| `regular` | `1 − CV` of the last inter-arrival gaps (needs ≥ 5): machines are metronomic | 0.9 |
| `tool` | SSH banner or HTTP fingerprint names `libssh`, `nmap`, `nikto`, `sqlmap`, `hydra`, `masscan` or `python-requests` | 2.0 |
| `variety` | Unique password fingerprints ÷ attempts (≥ 3 attempts) | 0.5 |

`score = σ(−2.8 + Σ wᵢ·xᵢ)`. The label is chosen by priority: `BRUTE_FORCE` (auth ≥ 0.3), then `PORT_SCAN` (ports ≥ 0.5), then `TOOL_PROBE`, then `LOW_SIGNAL`.

The weights are **hand-initialized heuristics, not a trained model**, and there is no measured false-positive rate. The unit tests pin down their behaviour: a single connection scores about 0.06, ten regular-interval login attempts exceed the 0.70 block threshold, and volume plus port count alone reach about 0.69, just under it.

## Adaptive deception and intrusion prevention

**Tarpit.** A decoy waits `round(2.5 × score, 1)` seconds before its banner and after each failed login, based on the source's latest score.

**Decoys.** Banners imitate old, attractive targets. Every login fails; input is never executed or used in a path. Limits:

- line length 4 KiB
- 15 s per read and 300 s per session
- 50 commands per session
- at most 256 sessions in total and 16 per source

**Blocking policy.** A source is blocked when its score reaches `block_threshold` and all of these hold:

1. **Attributed.** It completed a TCP handshake with a decoy. SYN-only evidence is spoofable and never blocks unless `syn_block_ttl` explicitly allows short blocks.
2. **Not protected.** It isn't in `safe`; isn't loopback, link-local, multicast, unspecified or reserved; and isn't one of the host's own default gateways or DNS resolvers (`protect_infrastructure`).
3. **Within limits.** Fewer than `max_blocks` blocks are active.

Every decision is recorded: an `ips_block` record (TTL, label, score, attribution), or one `ips_skip` record per source explaining why it wasn't blocked.

**Enforcement.** Mirage uses an `iptables` and `ip6tables` `MIRAGE` chain, or `firewalld` rich rules with `--timeout`. Bans escalate as `300 s × 4ⁿ`, capped at 24 h. Failed firewall commands are logged, counted in the health report, and not recorded as blocks.

On a graceful stop, all rules, the `INPUT` jump and the chain are removed. Leftovers from a crash are flushed at the next start, or removed with [`scripts/firewall_rollback.sh`](scripts/firewall_rollback.sh). Live enforcement needs `live = true` or `--live`; the default is dry-run, which only logs the commands.

## Evidence integrity

1. **Hash chain.** Each line of `events.jsonl` is `{"event", "hash", "prev", "ts"}`. `hash` is the SHA-256 of the sorted-key JSON of `{event, prev, ts}`, and `prev` links to the previous record (genesis: 64 zeros).
2. **Crash safety.**
   - On start the daemon re-validates the whole chain and refuses to extend a broken one.
   - It takes an exclusive lock and `fsync`s every record.
   - A torn final line is documented by a `vault_recovery` record holding the fragment's hash.
3. **Signed checkpoints.** The chain head is signed every `checkpoint_every` records, within `checkpoint_interval` seconds of any unsigned record, and at shutdown.
   - Each checkpoint line holds a sequence number, the record count, the head, a time, the **SHA-256 fingerprint of the signing certificate** and the hash of the previous checkpoint. The signature covers all of them.
   - Checkpoints therefore cannot be removed, reordered or replayed unnoticed, and each is tied to a specific certificate.
4. **PKI.** `mirage pki` runs a small CA:
   - **CA:** EC P-384 with `pathlen:0`, `keyCertSign` and `cRLSign`, ideally kept offline.
   - **Signing certificate:** for the sensor's key (EC P-256 by default), issued through a CSR, with `CA:FALSE`, `digitalSignature` and `nonRepudiation`, and a DNS SAN with the sensor name.
   - **Startup check:** the daemon refuses to start if the key is readable by group/other, doesn't match the certificate, sits inside the evidence directory, or the certificate is untrusted, revoked or expired. It warns `cert_warn_days` before expiry.
   - **Rotation:** keeps old certificates in `certs/<fingerprint>.crt`, so older checkpoints stay verifiable.
5. **External anchors.** Deleting the newest records *together with* their checkpoints can't be seen in the files alone. `checkpoint_mirror` (another file system or host) and `checkpoint_syslog` copy every checkpoint elsewhere, and `mirage verify --anchor` compares against them.
6. **Verification.** `mirage verify` checks:
   - the chain and each record
   - checkpoint sequence, chaining and counts
   - each signature against the certificate named by its fingerprint
   - that certificate's chain to the CA *at the time of signing*, its revocation status now (CRL), and the anchors

   It reports a specific failure (`TAMPERED record N`, `BROKEN CHAIN`, `BAD SIGNATURE`, `REVOKED`, `UNTRUSTED`, `TRUNCATED`, `ANCHOR MISMATCH`, …). With `--strict` it also fails on records not covered by a signature.
7. **Archives.** `mirage archive seal` encrypts with AES-256-CTR (OpenSSL, PBKDF2-SHA256 at 600k iterations) and authenticates header, manifest and ciphertext with HMAC-SHA256 under an independently derived key.
   - Opening verifies the MAC **before** decrypting, then extracts only manifest-listed regular files whose SHA-256 matches.
   - `--rotate` truncates the live log only after the new archive has been re-opened successfully, and records the archive hash and final chain head in `archive/INDEX`.

## Installation and deployment

Full instructions: [docs/operations.md](docs/operations.md). In short, on a Linux host:

```bash
sudo dnf install -y python3 python3-pip openssl tcpdump iptables-nft e2fsprogs   # or apt equivalents
sudo ./scripts/install.sh        # asks before each step; never enables the service or touches the firewall
sudo ./scripts/setup_pki.sh      # root CA + signing certificate (or the CSR workflow with an offline CA)
sudoedit /etc/mirage/mirage.conf # add your admin IP to `safe`; keep live = false at first
sudo mirage run                  # dry-run in the foreground; review decisions
# then set live = true and:
sudo systemctl enable --now mirage
sudo mirage health
```

Configuration lives in `/etc/mirage/mirage.conf`; every option is documented in [`config/mirage.conf.example`](config/mirage.conf.example). Unknown options are rejected at startup.

No secrets are shipped. The CA key, signing key, credential key and archive passphrases are generated or chosen on your machines, and `.gitignore` excludes keys, certificates, logs and archives.

## Command reference

| Command | Purpose |
|---|---|
| `mirage run [-c FILE] [--live] [--safe ADDR…] …` | Run the daemon (command-line options override the config file) |
| `mirage health [--file F] [--max-age S]` | Exit 0 ok, 1 degraded, 2 failed, stale or stopped |
| `mirage verify [LOG] [--pki-dir D] [--anchor F]… [--strict]` | Verify evidence offline |
| `mirage pki init-ca / request / sign / install / issue / rotate / revoke / crl / check / fingerprint` | PKI lifecycle |
| `mirage archive seal [--rotate] / verify / open --out DIR` | Authenticated evidence archives |
| `mirage credential-key PATH` | Create a persistent credential-fingerprint key (mode 0600) |
| `mirage demo [--keep]` | Localhost demonstration |
| `mirage lab-traffic TARGET [--i-own-this-lab]` | Synthetic traffic against your own Mirage host (loopback; private ranges only with the flag) |

Passphrases are read interactively or from a named environment variable (`--passphrase-env VAR`), never from the command line.

## Testing

```bash
python3 -m unittest discover -s tests -v
```

The suite has 185 tests. All of them are unprivileged:

- Firewall commands go to a recording fake runner.
- The sensor tests use a fake `tcpdump` script.
- Decoys bind only to `127.0.0.1` on ephemeral ports.
- PKIs are throwaway and created in temporary directories.

It covers:

- configuration validation
- credential redaction and sanitizing
- IPv4/IPv6 normalization and parsing
- decoy protocols and limits
- sensor supervision
- the profiler's maths and memory bounds
- IPS protection, attribution, escalation, failure handling and rollback
- PKI issuance, rotation, revocation, expiry and permissions
- vault recovery and checkpoints
- verifier tamper cases (modified, deleted and recomputed records; forged, reordered and truncated checkpoints; revoked or untrusted certificates; anchors)
- archive tampering, wrong passphrase, truncation and hostile tar members
- deployment artefacts and the demo client's target restrictions
- end-to-end integration runs, including the full demo

CI ([`.github/workflows/tests.yml`](.github/workflows/tests.yml)) runs the suite, shell syntax checks and `mirage demo` on Ubuntu with Python 3.10 and 3.12.

## What has been verified where

| Area | Status |
|---|---|
| Test suite: 185 tests | Passes locally on Windows with Python 3.12 and 3.14 (3 skips for POSIX-only permission and lock checks) |
| `mirage demo` end to end | Run successfully on Windows |
| Test suite on Linux (GitHub Actions, Ubuntu) | All 185 tests pass with no skips on Python 3.10 and 3.12, including the POSIX permission and `fcntl` lock tests |
| `mirage demo` on Linux (CI) | Passes: strict verification OK (20 records, 4 checkpoints), no plaintext passwords in the log |
| Live `tcpdump` capture, `iptables`/`ip6tables`/`firewalld` changes, `chattr +a`, the systemd unit and its sandboxing, `install.sh`, `firewall_rollback.sh`, `seal.sh` on a real host | **Not yet tested on a real Linux deployment.** Command construction and error handling are unit-tested against fakes; behaviour on a real host must be confirmed with the [safe deployment walkthrough](docs/operations.md#safe-deployment-walkthrough). |

## Security considerations and limitations

### Captured credentials

- **Passwords are never stored or printed in clear text.** Each becomes `pw_len` plus `pw_fp`, an HMAC-SHA256 fingerprint truncated to 64 bits, or only `pw_len` with `[credentials] mode = length`.
- **Fingerprint keys.** Without a key file, the fingerprint key is random per run. A persistent key (`mirage credential-key`) makes fingerprints comparable across restarts, but anyone holding the key and the logs can test guesses against them.
- **Usernames** are kept (sanitized) unless `hash_usernames = true`. People mistype real credentials into the wrong host, and passwords sometimes end up in username prompts. Treat logs as sensitive personal data, limit retention, and check the monitoring and data-protection rules that apply where you deploy.

### Enforcement risks

- **Spoofed and on-path traffic.** An on-path attacker can complete handshakes with a spoofed address, and a legitimate host that once touched a decoy can be scored up later. Safe-list management hosts, partners and critical infrastructure.
- **Self-lockout.** Always add your management address to `safe`, and start in dry-run.
- **IPv6 extension headers.** The IPv6 SYN filter reads TCP flags at a fixed offset, so SYNs behind extension headers are not seen by the sensor. Decoy connections are unaffected.
- **Crashed daemon.** After `SIGKILL` or a crash, `iptables` rules remain until the next start or `firewall_rollback.sh`. `firewalld` rules expire on their own.
- **Exposure.** Decoys are meant to be reachable; don't run them on hosts whose other services you can't tolerate being probed harder.

### Evidence integrity limits

- **Root on the sensor can sign.** The daemon must be able to read its signing key, so root on the sensor can sign a forged continuation. Keep the CA offline, anchor checkpoints off-host, and revoke the certificate after a compromise; history anchored before that stays provable.
- **Unsigned window.** Records are unsigned for at most `checkpoint_interval` seconds or `checkpoint_every` records; `--strict` reports them.
- **Revocation freshness.** Revocation is only as fresh as the CRL copy the verifier has, and the CRL must be refreshed before it expires (30 days by default).
- **Archive passphrases** reach OpenSSL through its environment, which is visible to root on that machine. Extraction holds one member in memory at a time.

### Operational limits

- **Untrained model.** The weights are heuristic; see [Roadmap](#roadmap).
- **Bounded resources.** Under a flood, the queue drops events (counted and reported in health) rather than exhausting memory: availability is chosen over completeness.
- **Low-interaction decoys.** These are emulations that a careful attacker can fingerprint; for example, the SSH decoy never completes key exchange.
- **No TLS endpoints.** Mirage exposes no TLS endpoints, so the PKI issues no server or client TLS certificates; its only purpose is evidence signing. See [docs/architecture.md](docs/architecture.md#design-decisions-and-trade-offs).

## Project structure

```
src/mirage/            the package (see the module table above)
tests/                 unit and integration tests (+ fixtures/fake_tcpdump.py)
config/                mirage.conf.example
deploy/                mirage.service (systemd)
scripts/
  install.sh           guided installation (asks before each privileged step)
  setup_pki.sh         single-host PKI bootstrap
  harden.sh            evidence directory permissions + append-only files
  seal.sh              stop-checked archive + rotation wrapper
  firewall_rollback.sh list and remove leftover firewall rules (with confirmation)
  demo_localhost.sh    runs `mirage demo`
  demo_attack.sh       isolated-lab attack simulation (private targets only)
docs/
  architecture.md      design, data formats, trade-offs
  operations.md        deployment and operations guide
```

## Roadmap

Not implemented yet:

- Calibrate or train the profiler on labelled traffic and publish evaluation metrics.
- A native `nftables` backend with named sets and per-element timeouts.
- Ship checkpoints to a dedicated remote write-once store (currently a mirror file and syslog).
- Run the daemon as an unprivileged user with ambient capabilities, with signing in a separate process or a hardware token.
- Higher-interaction decoys (for example, a real SSH key exchange).

## License

Released under the [MIT License](LICENSE).
