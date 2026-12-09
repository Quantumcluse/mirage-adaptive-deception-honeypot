# Project Mirage

**Adaptive Deception Honeypot & Attacker Profiler**

An adaptive network deception and intrusion prevention system featuring decoy services, behavioral attacker profiling, adaptive tarpitting, and cryptographic forensic logging.

Mirage is a single asynchronous Python daemon for Linux. It exposes decoy network services that have no legitimate users, so any connection to them is suspicious by definition. It watches for SYN probes against the rest of the host and builds a behavioral profile for every source address. Sources that look increasingly hostile get slower and slower responses. Once a source crosses a threshold, a timed firewall `DROP` rule blocks it. Every application-level event is written to a SHA-256 hash-chained log whose chain head is periodically signed with an RSA key, so the evidence can be checked offline for tampering.

> [!WARNING]
> Mirage is a research/defensive tool. Deploy it only on hosts and networks you own or are explicitly authorized to monitor. The decoys **capture the usernames and passwords that clients submit**. Use only controlled, synthetic test credentials, and read [Security considerations](#security-considerations-and-limitations) before running it anywhere real traffic can reach.

---

## Contents

- [Problem statement](#problem-statement)
- [Key features](#key-features)
- [System architecture](#system-architecture)
- [Event processing pipeline](#event-processing-pipeline)
- [Behavioral threat profiling](#behavioral-threat-profiling)
- [Adaptive deception and intrusion prevention](#adaptive-deception-and-intrusion-prevention)
- [Cryptographic logging and verification](#cryptographic-logging-and-verification)
- [Technology stack](#technology-stack)
- [Project structure](#project-structure)
- [Prerequisites](#prerequisites)
- [Installation](#installation)
- [Configuration](#configuration)
- [Running Mirage](#running-mirage)
- [Safe testing and demonstration](#safe-testing-and-demonstration)
- [Security considerations and limitations](#security-considerations-and-limitations)
- [Roadmap](#roadmap)

---

## Problem statement

Host-based intrusion prevention is usually tuned on production ports with static thresholds or signatures. That creates two problems:

1. **False positives.** Legitimate clients that retry, reconnect or burst can trip a static rate limit.
2. **Little attacker insight.** A packet is dropped, and the defender learns nothing about *what* the source was trying to do.

Mirage takes a deception-first approach. Decoy services on dedicated ports have no legitimate users, which gives a high-signal source of hostile behavior. Mirage scores sources across several behavioral dimensions instead of reacting to a single packet, responds in proportion to the score (slowing a source down before blocking it), and keeps a tamper-evident record of what happened.

## Key features

| Capability | Implementation | Status |
|---|---|---|
| Decoy services | SSH (2222), FTP (2121), Telnet (2323) and HTTP (8080) emulations on `asyncio` sockets. They send static text only and never execute client input. | Implemented |
| Credential and fingerprint capture | FTP and Telnet login attempts, SSH client identification strings, HTTP request line and `User-Agent` | Implemented |
| Passive SYN sensor | `tcpdump` BPF filter for inbound SYN-only packets on non-decoy ports | Implemented |
| Behavioral profiler | Per-source, six-feature logistic scoring model with attack classification | Implemented (hand-tuned weights) |
| Adaptive tarpit | Every decoy reply is delayed by `2.5 s × the source's latest score` | Implemented |
| Intrusion prevention | Timed `DROP` rules via an `iptables` `MIRAGE` chain or `firewalld` rich rules, with escalating ban times for repeat offenders | Implemented; **dry-run by default** |
| Safety controls | IP address validation, no-shell `subprocess` calls, admin safe-list, explicit `--live` opt-in | Implemented |
| Tamper-evident log | SHA-256 hash-chained JSONL plus RSA-SHA256 signed checkpoints | Implemented |
| Offline verifier | `verify.py` checks chain continuity, record integrity and checkpoint signatures | Implemented |
| Local PKI | A local Root CA issues the X.509 certificate for the vault signing key | Implemented (script) |
| Log hardening and sealing | `chattr +a` append-only files, owner-only permissions, AES-256 encrypted archives (`openssl enc`, PBKDF2) | Implemented (scripts) |

## System architecture

```
                         ┌─────────────────────────────── mirage.py (asyncio daemon) ───────────────────────────────┐
  Remote source          │                                                                                         │
 ───────────────┐        │   decoys.py  SSH :2222  FTP :2121  Telnet :2323  HTTP :8080 ──┐                         │
  TCP connect   ├───────►│     ▲  tarpit delay = 2.5 s × score                          │ connect / auth /        │
                │        │     │                                                        │ fingerprint events      │
  SYN probes to │        │   sensor.py  tcpdump (inbound SYN, non-decoy ports) ─────────┤ syn events              │
  other ports   ├───────►│                                                              ▼                         │
 ───────────────┘        │                                                       asyncio.Queue                    │
                         │                                                              │                         │
                         │                  ┌───────────────────────────────────────────┤                         │
                         │                  ▼                                           ▼                         │
                         │   vault.py  hash-chained JSONL          profiler.py  per-source features → score       │
                         │   + RSA-signed checkpoints              → label (BRUTE_FORCE / PORT_SCAN / …)          │
                         │   (non-SYN events, ips_block events)                         │                         │
                         │                  ▲                                           │ score ≥ 0.70            │
                         │                  └──────────── ips_block record ◄── ips.py  timed DROP (iptables /      │
                         │                                                            firewalld), escalating TTL   │
                         └─────────────────────────────────────────────────────────────────────────────────────────┘

  Offline:  mirage verify (chain + certificate-bound signatures + anchors)    mirage pki    scripts/
```

| Module | Responsibility |
|---|---|
| [`src/mirage/daemon.py`](src/mirage/daemon.py) | Entry point and orchestrator: CLI, event loop, scoring thresholds, console output, block decisions |
| [`src/mirage/decoys.py`](src/mirage/decoys.py) | Decoy protocol handlers and listener start-up |
| [`src/mirage/sensor.py`](src/mirage/sensor.py) | `tcpdump` subprocess and output parser for SYN-only probes |
| [`src/mirage/profiler.py`](src/mirage/profiler.py) | Per-source behavioral state, feature extraction, logistic scoring, labels, tarpit delay |
| [`src/mirage/ips.py`](src/mirage/ips.py) | Firewall enforcement with dry-run, safe-list, escalation and expiry |
| [`src/mirage/vault.py`](src/mirage/vault.py) | Append-only hash chain and periodic OpenSSL signatures |
| [`src/mirage/verify.py`](src/mirage/verify.py) | Standalone integrity and signature auditor |

See [docs/architecture.md](docs/architecture.md) for record formats and a closer look at each component.

## Event processing pipeline

1. **Capture.** Decoy handlers emit `connect`, `auth` (FTP/Telnet credentials) and `fingerprint` (SSH client banner, HTTP `User-Agent` and request line) events. The sensor emits `syn` events for SYN-only packets to non-decoy ports. All events go onto one `asyncio.Queue`.
2. **Filter.** Events from `ignore` networks (for example your own monitoring probes) are dropped immediately. Safe-listed sources are still logged and scored; they are just never blocked.
3. **Record first.** Every non-`syn` event is appended to the vault *before* any enforcement decision. SYN events are scored but not logged, so a SYN flood cannot fill the evidence log.
4. **Score.** The profiler updates the source's state and returns a score (0–1), a label and the feature vector.
5. **Respond.**
   - The score sets the tarpit delay for the source's next decoy replies.
   - If `score ≥ 0.70` and the source isn't already blocked, the **attribution policy** applies. Mirage blocks only sources that completed a TCP handshake with a decoy, which an off-path attacker can't spoof. Then `ips.py` installs a timed block and an `ips_block` record (TTL, label, score, ports seen, attribution) is written to the vault.
   - If the source is protected or only has SYN evidence, a single `ips_skip` record explains why it wasn't blocked.
6. **Expire.** Every 5 seconds a reaper task removes expired `iptables` rules. `firewalld` rules expire on their own through `--timeout`.
7. **Shut down.** On exit the daemon flushes the `MIRAGE` chain (live `iptables` mode) and writes a final signed checkpoint.

Console output is colour-coded by score: green below 0.35, yellow from 0.35 to 0.70, and red at 0.70 or above.

## Behavioral threat profiling

[`profiler.py`](src/mirage/profiler.py) keeps a per-source profile: the last 200 event timestamps, the distinct ports contacted, the submitted passwords, detected tool signatures and the authentication count. It computes six features in [0, 1]:

| Feature | Signal | Weight |
|---|---|---|
| `rate` | Events from the source in the last 10 s, ÷ 15, capped at 1 | 1.6 |
| `ports` | Distinct ports contacted (decoys + SYN sensor), ÷ 10, capped at 1 | 2.0 |
| `auth` | Credential submissions, ÷ 10, capped at 1 | 1.8 |
| `regular` | `1 − CV` of the last 10 inter-arrival gaps (needs ≥ 5 gaps). Machines are metronomic; people are not. | 0.9 |
| `tool` | 1 if the SSH banner or HTTP fingerprint contains `libssh`, `nmap`, `nikto`, `sqlmap`, `hydra`, `masscan` or `python-requests` | 2.0 |
| `variety` | Unique passwords ÷ attempts (needs ≥ 3 attempts), a dictionary-attack signature | 0.5 |

The threat score is a logistic function of these features:

```
score = σ(−2.8 + Σ wᵢ · xᵢ)
```

The label is chosen by priority: `BRUTE_FORCE` (`auth ≥ 0.3`), then `PORT_SCAN` (`ports ≥ 0.5`), then `TOOL_PROBE`, then `LOW_SIGNAL`.

How the current weights behave, as covered by the unit tests:

- A single connection scores about 0.06 (`LOW_SIGNAL`).
- Ten credential attempts at a regular interval exceed 0.70 and are blocked as `BRUTE_FORCE`.
- A fast sweep over ≥ 10 ports at a regular interval exceeds 0.70 and is blocked as `PORT_SCAN`.
- Volume and port count alone reach only σ(0.8) ≈ 0.69, just under the block threshold. In practice, blocking therefore also depends on timing regularity, a tool signature or credential activity.

> The weights are **hand-initialized heuristics**, not a trained model. They should be calibrated on labelled traffic before any real deployment (see [Roadmap](#roadmap)).

## Adaptive deception and intrusion prevention

**Tarpitting.** Before sending its banner, and after each failed FTP/Telnet login, a decoy sleeps for `round(2.5 × score, 1)` seconds, using the source's most recent score. Benign sources see almost no delay. Automated tools slow down to as much as about 2.5 s per exchange, which wastes the attacker's time while more evidence accumulates.

**Decoy realism and safety.** The banners imitate old, attractive targets (`OpenSSH_5.3`, `ProFTPD 1.3.3c`, Ubuntu 10.04 Telnet, a "Router Admin" web page). Every login fails. No input is ever interpreted, executed or used to build a file path. Idle connections close after 15 s.

**Intrusion prevention** ([`ips.py`](src/mirage/ips.py)):

- **Backends:** `iptables` (a dedicated `MIRAGE` chain jumped to from `INPUT`) or `firewalld` (a timed rich rule).
- **Escalation:** each repeat block of the same source lasts `300 s × 4ⁿ` (5 min, 20 min, 80 min, …), capped at 24 h.
- **Safety:**
  - Dry-run by default; real rules require `--live`.
  - Every address is parsed by `ipaddress` before use, and commands run as argument lists without a shell, so there is no injection path.
- **Never blocked:**
  - `safe` networks (addresses or CIDRs)
  - loopback, link-local, multicast, unspecified and reserved addresses
  - the host's own default gateways and DNS resolvers, read from `/proc/net/route`, `/proc/net/ipv6_route` and `/etc/resolv.conf` (`protect_infrastructure = true`)
- **Attribution:** SYN-only evidence never causes a block unless you opt in with `syn_block_ttl` (seconds), and even then the block is capped at that short TTL.
- **Damage limits:**
  - `max_blocks` (default 1000) caps simultaneous blocks, so a spoofing flood can't fill the firewall.
  - A firewall command that fails is logged, and the address is not recorded as blocked.
- **Rollback:** rules left by a crashed run are flushed at startup. Shutdown removes every rule, the `INPUT` jump and the `MIRAGE` chain (`iptables`), or each rich rule (`firewalld`).

## Cryptographic logging and verification

**Hash chain.** Each record in `events.jsonl` is written as:

```json
{"event": {...}, "hash": "<sha256>", "prev": "<previous record hash>", "ts": 1700000000.123}
```

`hash` is the SHA-256 of the canonical (sorted-key) JSON of `{ts, prev, event}`. The first record links to a genesis value of 64 zeros. Changing, inserting or deleting any record breaks every later link.

**Restart and recovery.** On startup the daemon re-validates the entire existing chain and **refuses to append to a log whose chain is broken**. It takes an exclusive lock (`events.jsonl.lock`) so two processes can't interleave writes. Every record is `fsync`ed by default. If a crash left a torn final line, the daemon terminates it and appends a `vault_recovery` record containing the fragment's SHA-256. `mirage verify` then accepts the fragment as a documented crash artifact (with a warning) instead of reporting tampering. An unreadable line *without* such a marker fails verification.

**Signed checkpoints.** Anyone with write access could recompute a whole hash chain, so the daemon signs the chain head:
- every `checkpoint_every` records (default 5);
- within `checkpoint_interval` seconds of any unsigned record (default 30);
- at shutdown.

Each checkpoint is a JSON line in `events.jsonl.checkpoints` containing a sequence number, the record count, the head hash, a timestamp, the SHA-256 fingerprint of the signing certificate and the hash of the previous checkpoint line. Removing, reordering or forging any checkpoint is therefore detectable. The signing key and certificate come from Mirage's own PKI (`mirage pki`, see below). At startup the daemon refuses to run if the key is readable by group/other, doesn't match its certificate, sits inside the evidence directory, or the certificate is untrusted, revoked or expired.

**External anchors.** Deleting the newest records *together with* their checkpoint can't be detected from the files alone. Set `checkpoint_mirror` (a path on another file system or host) and/or `checkpoint_syslog = true` (journald / remote syslog). Then `mirage verify --anchor <file>` reports any anchored checkpoint missing from the log.

**Verification.** [`verify.py`](src/mirage/verify.py) recomputes the whole chain and checks every checkpoint against it and against the public key. It reports `OK`, `TAMPERED record N`, `BROKEN CHAIN at record N`, `UNREADABLE record at line N`, `CHECKPOINT N does not match chain`, `MALFORMED checkpoint line N`, `MISSING checkpoints file` or `BAD SIGNATURE at checkpoint N`. It exits non-zero on failure and warns about records written after the last signed checkpoint.

**Hardening and sealing.**

- [`scripts/harden.sh`](scripts/harden.sh) creates `/var/lib/mirage` with mode `0700` and owner-only log files, and makes the log files append-only with `chattr +a`.
- `mirage archive seal` (wrapped by [`scripts/seal.sh`](scripts/seal.sh), which also lifts and restores `+a`) writes an **authenticated** encrypted archive using encrypt-then-MAC:
  - **Encryption:** AES-256-CTR via `openssl enc`, key from PBKDF2-SHA256 at 600k iterations.
  - **Authentication:** HMAC-SHA256 with an independent key, covering the header (including a SHA-256 manifest of every file) and the ciphertext.
  - **Before rotating:** the archive is fully re-opened and checked before the live log is truncated, and `archive/INDEX` records the archive's hash and the final chain head.
  - **Opening:** `mirage archive open` verifies the MAC *before* decrypting, then extracts only manifest-listed regular files whose hashes match, rejecting path traversal and links.

## Technology stack

- **Python ≥ 3.9**, standard library only (`asyncio`, `subprocess`, `hashlib`, `ipaddress`, `statistics`, `json`, `argparse`)
- **OpenSSL** for RSA signing and verification, the X.509 PKI and AES-256 archive encryption
- **tcpdump / BPF** for passive SYN capture
- **Netfilter** through `iptables`, or **firewalld**, for enforcement
- **e2fsprogs** (`chattr`, `lsattr`) for append-only logs
- **Bash** for the operational scripts
- **unittest** for the test suite (no third-party test dependencies)

## Project structure

```
mirage-adaptive-deception-honeypot/
├── src/mirage/
│   ├── cli.py             # `mirage` command (run, verify)
│   ├── config.py          # INI configuration + validation
│   ├── daemon.py          # orchestrator: event loop, scoring, enforcement, shutdown
│   ├── decoys.py          # SSH, FTP, Telnet, HTTP decoy handlers
│   ├── sensor.py          # tcpdump-based SYN sensor
│   ├── profiler.py        # behavioral scoring model
│   ├── ips.py             # firewall enforcement (iptables / firewalld)
│   ├── vault.py           # hash-chained, signed evidence log
│   └── verify.py          # offline integrity auditor
├── scripts/
│   ├── setup_pki.sh       # single-host PKI bootstrap (wraps `mirage pki`)
│   ├── harden.sh          # log directory permissions + append-only files
│   ├── seal.sh            # encrypt and rotate evidence
│   └── demo_attack.sh     # controlled recon / brute-force simulation
├── tests/                 # unit and loopback-only integration tests
├── docs/
│   └── architecture.md    # component and data-format reference
├── pyproject.toml         # package metadata; `mirage` console command
├── requirements.txt       # no third-party deps; lists system tools
├── .gitignore
└── .gitattributes
```

## Prerequisites

- A **Linux** host. The sensor, IPS and hardening scripts rely on Linux-only tools. Fedora is the reference platform.
- Python ≥ 3.9
- `openssl`, `tcpdump`, `iptables` (or `firewalld`) and `e2fsprogs`
- Root privileges. `tcpdump` needs raw capture, the default paths are under `/var/lib` and `/opt`, and `--live` changes firewall rules.
- For demonstrations: a **separate, isolated** test machine with `nmap`, `hydra` and `curl`

## Installation

```bash
# Fedora / RHEL (use apt equivalents on Debian/Ubuntu)
sudo dnf install -y python3 openssl tcpdump iptables-nft e2fsprogs

git clone https://github.com/Quantumcluse/mirage-adaptive-deception-honeypot.git
cd mirage-adaptive-deception-honeypot
sudo python3 -m pip install .     # installs the `mirage` command; no third-party packages

# 1. Create the PKI: CA in /root/mirage-ca (move it off-host afterwards),
#    signing key/certificate in /etc/mirage/pki (key mode 0400)
sudo ./scripts/setup_pki.sh

# 2. Create the evidence directory and append-only log files
sudo ./scripts/harden.sh
```

`setup_pki.sh` generates **private keys** (`ca.key`, `signing.key`). They must never be committed or copied to verifiers. The repository's `.gitignore` excludes `*.key`, `*.pem`, `*.crt` and similar files.

## Configuration

Mirage is configured on the command line; it reads no configuration files or environment variables.

| Option | Default | Description |
|---|---|---|
| `--log` | `/var/lib/mirage/events.jsonl` | Evidence log; checkpoints go to `<log>.checkpoints` |
| `--pki-dir` | `/etc/mirage/pki` | Signing key, certificate, CA certificate and CRL; must not be inside the evidence directory |
| `--backend` | `iptables` | `iptables` or `firewalld` |
| `--live` | off | Apply real firewall rules; without it, rules are only printed |
| `--safe` | `127.0.0.1 ::1` | Addresses/CIDRs that are never blocked (still logged and scored). Always include your admin/management IP. |
| `--syn-block-ttl` | `0` | Allow blocks of at most this many seconds on SYN-only (spoofable) evidence; `0` disables them |

These are constants in the source, changed by editing code:

- Decoy ports and banners: `PORTS` and `BANNERS` in `decoys.py`
- Thresholds: `TARPIT = 0.35` (display only) and `BLOCK = 0.70` in `mirage.py`
- Feature weights, bias and tool signatures: `W`, `BIAS` and `TOOLS` in `profiler.py`
- Checkpoint interval: `Vault(every=5)`
- Ban schedule: `300 × 4ⁿ`, capped at `86400` s, in `ips.py`

`seal.sh` reads the archive passphrase from the `MIRAGE_PASS` environment variable. Set it in the shell session that runs the script; don't store it in a file. For that reason no `.env` file is used or provided.

## Running Mirage

```bash
# Dry-run (recommended first): decoys, sensor, profiling and logging are active,
# firewall commands are printed but NOT executed
sudo mirage run --safe <your-admin-ip>

# Live enforcement
sudo mirage run --live --safe <your-admin-ip>

# firewalld hosts
sudo mirage run --live --backend firewalld --safe <your-admin-ip>
```

Stop the daemon with `Ctrl+C`. In live `iptables` mode it flushes the `MIRAGE` chain, and it always writes a final signed checkpoint.

**Verify the evidence log:**

```bash
sudo mirage verify                                  # default paths, CA from /etc/mirage/pki
mirage verify /path/events.jsonl --pki-dir /path/to/public-pki --strict \
    --anchor /mnt/anchor/checkpoints.mirror        # with an external anchor
```

**Seal and rotate the evidence** (stop the daemon first, because it keeps the chain head in memory):

```bash
sudo systemctl stop mirage        # or stop the foreground daemon
sudo ./scripts/seal.sh            # prompts for the archive passphrase

# later, on an analysis machine:
mirage archive verify mirage-<timestamp>.marc           # authenticity only
mirage archive open mirage-<timestamp>.marc --out case-42/
mirage verify case-42/events.jsonl --pki-dir <public pki copy> --strict
```

## Safe testing and demonstration

### Automated tests (no privileges, no network exposure)

```bash
python3 -m unittest discover -s tests -v
```

The suite covers the following. It never starts `tcpdump`, never changes firewall rules and binds only to `127.0.0.1` on ephemeral ports.

- **Profiler:** feature maths, labels, threshold behaviour and per-source isolation, using a controlled clock
- **IPS:** dry-run commands for both backends, the safe-list, IP validation and rejection of injection strings, escalation and cap, expiry. `subprocess.run` is patched so that it fails if called.
- **Vault + verifier:** chain structure, checkpoints, detection of modified, deleted and fully-recomputed records, wrong-key rejection and restart continuity. This uses a throwaway RSA key in a temporary directory, so the `openssl` CLI is required.
- **Decoys:** the protocol exchange for all four services, using synthetic credentials only
- **Sensor:** the `tcpdump` output parser

### Controlled end-to-end demonstration

Use an **isolated lab network** (for example two VMs on a host-only network) that you own:

1. On the Mirage VM, start in dry-run first: `sudo mirage run --safe <admin-ip>`.
2. On a separate test VM, run:
   ```bash
   ./scripts/demo_attack.sh <mirage-vm-ip> brute   # Hydra against the FTP decoy, synthetic wordlist
   ./scripts/demo_attack.sh <mirage-vm-ip> recon   # nmap SYN sweep + service detection
   ```
   `demo_attack.sh` writes a small, well-known password list to `/tmp/mirage_pw.txt` and uses the username `admin`. These are synthetic values; never substitute real credentials.
3. Watch the score climb, the tarpit engage and the `BLOCKED` decision appear. Then repeat with `--live` to confirm the `DROP` (the script's final `curl` should time out).
4. Run `mirage verify` and expect `VERIFY: OK`. Then edit one byte of a record and run it again to see tamper detection.

> **Note:** loopback is never blocked, so a loopback-only demonstration shows scoring, tarpitting and `ips_skip` decisions, but not `DROP` rules. To see real blocks, use a second machine.

Never point `demo_attack.sh` at systems you don't own or aren't authorized to test.

## Security considerations and limitations

### Captured credentials

Submitted passwords are **never stored or printed in clear text**. The decoy handler replaces each password with `pw_len` and `pw_fp`, a keyed HMAC-SHA256 fingerprint truncated to 64 bits. Fingerprints show whether passwords repeat, which feeds the profiler's `variety` feature, but they can't be reversed without the key. Set `[credentials] mode = length` to drop fingerprints entirely, or `hash_usernames = true` to fingerprint usernames too.

By default the fingerprint key is random for each run. Create a persistent key with `mirage credential-key /etc/mirage/credential.key` (mode `0600`) and set `key_file`, so fingerprints can be compared across restarts. Protect that key: anyone holding both the key and the logs can test password guesses against the fingerprints.

Usernames are kept by default (sanitized and truncated), because they are useful intelligence. Every attacker-supplied string (usernames, SSH banners, HTTP headers) has control characters escaped, so it can't inject terminal escape sequences into the operator's console.

Even redacted, capturing login attempts creates real obligations:

- People mistype real credentials into the wrong host, and attackers replay credentials leaked from elsewhere. A decoy reachable by real users or the internet may capture **genuine secrets belonging to third parties**.
- Usernames, and passwords accidentally typed into a username prompt, are still recorded unless `hash_usernames = true`.
- Use only **controlled, synthetic test credentials** in demonstrations and testing.
- Treat the log as sensitive data. `harden.sh` makes it owner-only (`0700` directory, `0600` files); limit retention, seal it with `seal.sh`, and never commit or share raw logs. This repository's `.gitignore` excludes `*.jsonl`, checkpoints, archives and captures.
- Check the legal and privacy requirements (consent, monitoring notices, data protection) that apply where you deploy it.

### Enforcement risks

- **Spoofed traffic.** The sensor can't tell a real SYN from a spoofed one, so by default SYN-only sources are never blocked (see the attribution policy above). Residual risks:
  - An on-path attacker can complete handshakes with a spoofed source address.
  - A legitimate host that once touched a decoy could later be framed with spoofed SYNs.
  - Safe-list partners and critical infrastructure explicitly.
- **Self-lockout.** Always pass your management IP to `--safe`, and start in dry-run.
- **IPv6 coverage.** Decoys listen dual-stack (`0.0.0.0` and `::`); IPv4-mapped peers are normalized to IPv4. The sensor parses `IP6` lines, and blocks use `ip6tables` or a `family="ipv6"` rich rule. The IPv6 SYN filter reads the TCP flags at a fixed offset, so SYNs carried behind IPv6 extension headers are not seen by the sensor (decoy connections are unaffected).
- **Rule lifecycle.** A clean stop (`SIGTERM`/`SIGINT`) removes every rule, and the next start flushes leftovers. After a `SIGKILL` or crash, `iptables` rules stay in place until Mirage restarts or you flush them manually. `firewalld` rules still expire through `--timeout`.
- **Exposure.** Decoys listen on `0.0.0.0` and `tcpdump` captures on all interfaces.

### Evidence integrity limits

- **Root on the sensor can still sign.** The signing key must be readable by the daemon, so an attacker with root on the sensor can sign a forged continuation. Keep the CA offline, and anchor checkpoints off-host so history before the compromise stays provable.
- **Unsigned window.** Records are unsigned for at most `checkpoint_interval` seconds or `checkpoint_every` records. Records removed inside that window, together with any later checkpoint, are only detectable with an external anchor. `mirage verify --strict` fails if any record is unsigned.
- Archive passphrases are passed to OpenSSL through its environment. Unlike the command line, that's readable only by the same user and root, but it isn't invisible to root. Archives are processed in memory during extraction; very large logs should be rotated more often.
- Archives from versions before 0.2 (`*.tgz.enc`, AES-256-CBC without authentication) can still be decrypted with `openssl enc -d`, but they cannot be authenticated.

### Operational limits

- **Hand-tuned model.** Weights are heuristic and untrained. There is no measured false-positive or false-negative rate.
- **Resource limits.**
  - Bounded `[limits]`: at most `max_sources` profiles (least recently seen evicted first), idle profiles expire after `profile_idle_ttl`, and each profile's collections have fixed maximum sizes.
  - The event queue is capped at `queue_size`; overflow is dropped and counted rather than growing memory.
  - Decoy sessions are capped overall (`max_sessions`) and per source (`max_sessions_per_source`). Repeat-offender history is capped and forgotten after a quiet week.
  - Under a sustained connection flood, events can therefore be dropped: availability is chosen over completeness.
- **Sensor supervision.** `tcpdump` is supervised. A missing binary, missing privileges or a crash is logged with tcpdump's own error output, reported in the health file, and retried with exponential backoff. With `[sensor] mode = required` the daemon stops instead of running without SYN detection. Run `mirage health` (exit code 0 ok, 1 degraded, 2 failed or stale) to check status from monitoring or systemd.
- **Fatal checkpoint errors.** If the signing key is missing or unreadable, the first checkpoint raises an exception and stops the daemon.
- **Shallow decoys.** These are low-interaction emulations. A careful attacker can fingerprint them (for example, the SSH decoy never completes key exchange).
- **Platform coverage.** The automated tests run on any OS with Python and OpenSSL. The live daemon, sensor and firewall integration are Linux-only and are **not** covered by the automated tests.

## Roadmap

Planned or suggested improvements, **none of which are implemented yet**:

- Train the profiler weights (logistic regression) or add an anomaly model on labelled captures, and publish evaluation metrics.
- Add a native `nftables` backend with named sets and per-element timeouts.
- Ship checkpoints to a dedicated remote, write-once store (currently: mirror file and syslog).
- Add a configuration file and systemd unit, and run without root using capabilities (`CAP_NET_RAW`, `CAP_NET_ADMIN`).
