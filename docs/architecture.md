# Architecture reference

This document covers Mirage's internal design, data formats and the reasoning behind its main decisions. It describes the code in `src/mirage/` as it stands. For deployment, see [operations.md](operations.md).

## Process model

`mirage run` is one Python process running one `asyncio` event loop:

| Task | Role |
|---|---|
| Decoy listeners | One `asyncio.start_server` per port and bind address (default `0.0.0.0` and `::`). Addresses the host can't use, such as IPv6 when it is disabled, are skipped; startup fails if no listener starts. |
| SYN sensor | Supervises a `tcpdump` subprocess: reads its output, restarts it with exponential backoff (1 s up to 60 s, reset after 60 s of stable running), and keeps its stderr for diagnostics. States: `starting`, `running`, `restarting`, `unavailable`, `stopped`. |
| Consumer | Takes events from a bounded `asyncio.Queue` and calls `handle()`. |
| Reaper | Every 5 s: expires firewall blocks and idle profiles, writes time-based checkpoints and re-checks certificate expiry. |
| Health writer | Every `health_interval` seconds, atomically writes the health JSON. |

Blocking work (file writes with `fsync`, OpenSSL signing, firewall commands) runs in `asyncio.to_thread`, so slow I/O doesn't stall the decoys.

**Shutdown.** `SIGTERM` or `SIGINT` triggers an orderly sequence:

1. Close the listeners.
2. Stop the sensor.
3. Drain the queue.
4. Remove all firewall rules.
5. Write a final signed checkpoint.
6. Close the vault.
7. Write a final health file with status `failed` and the problem "daemon stopped", so monitoring sees the daemon is down.

A fatal error (for example, a vault write failure, or the sensor failing in `required` mode) takes the same path and exits non-zero.

## Event schema

Producers emit plain dictionaries. `src` is always a normalized IP address string: IPv4-mapped IPv6 addresses are unwrapped and zone IDs dropped.

| `type` | Producer | Fields | Logged? |
|---|---|---|---|
| `connect` | decoys | `src`, `port`, `svc` | yes |
| `auth` | FTP, Telnet | `src`, `port`, `svc`, `user` or `user_fp`, `pw_len`, `pw_fp` (HMAC mode only) | yes |
| `fingerprint` | SSH, HTTP | `src`, `port`, `svc`, `fp` (sanitized client banner, User-Agent or request line) | yes |
| `syn` | sensor | `src`, `port` | **no** (scored only; a SYN flood can't fill the evidence log) |
| `ips_block` | daemon | `src`, `ttl`, `label`, `score`, `ports_seen`, `attribution` (`handshake` or `syn-only`) | yes |
| `ips_skip` | daemon | `src`, `label`, `score`, `reason` (once per source) | yes |
| `vault_recovery` | vault | `reason`, `sha256` and `bytes` of the incomplete fragment | yes |

## Decoy behaviour

| Service | Default port | Behaviour |
|---|---|---|
| SSH | 2222 | Sends an `OpenSSH_5.3` banner, reads the client identification line as a fingerprint, then closes. There is no key exchange. |
| FTP | 2121 | `220` banner. `USER` → `331`. `PASS` → redacted `auth` event, tarpit delay, `530`. `QUIT` → `221`. Anything else → `500`. More than 50 commands → `421`. |
| Telnet | 2323 | A `login:` / `Password:` loop; each attempt produces a redacted `auth` event, a tarpit delay and `Login incorrect`. |
| HTTP | 8080 | Reads at most 50 headers, fingerprints the request line and User-Agent, and returns a static "Router Admin" page. |

**Limits.** Lines are capped at 4096 bytes, each read times out after 15 s, and a session ends after 300 s. A `SessionLimiter` caps concurrent sessions in total (`max_sessions`) and per source (`max_sessions_per_source`); refused sessions are counted in the health report.

## Profiler

- **Profiles.** They live in an `OrderedDict` used as an LRU cache: at most `max_sources` are kept, the least recently seen is evicted first, and a profile expires after `profile_idle_ttl` seconds without activity.
- **Fixed-size state.** Each profile keeps at most 200 timestamps, 256 ports and 50 password fingerprints, plus a small set of tool names.
- **Verified sources.** `verified` is set when the source produced a `connect`, `auth` or `fingerprint` event, all of which require a completed TCP handshake.
- **Tarpit lookup.** `tarpit_delay()` uses the last computed score and never creates a profile, so the lookup can't be used to grow memory.

Features, weights and labels are described in the [README](../README.md#behavioral-threat-profiling).

## Enforcement (`ips.py`)

`IPS.block(ip)`:

1. Parses and normalizes `ip`; an invalid address raises `ValueError`.
2. Refuses protected addresses (`protected_reason`):
   - `safe` networks
   - loopback, link-local, multicast, unspecified and reserved addresses
   - discovered infrastructure: default gateways from `/proc/net/route` and `/proc/net/ipv6_route`, and resolvers from `/etc/resolv.conf`
3. Refuses if the address is already blocked or `max_blocks` is reached.
4. Computes `ttl = min(300 × 4^strikes, 86400)`, optionally capped by the caller (SYN-only blocks use `syn_block_ttl`). Strike history is bounded at 10,000 entries and forgets a source after 7 quiet days.
5. Runs one of the following, as argument lists with no shell, a 15 s timeout and a return-code check:
   - `iptables|ip6tables -A MIRAGE -s <ip> -j DROP`
   - `firewall-cmd --add-rich-rule='rule family="ipv4|ipv6" source address="<ip>" drop' --timeout=<ttl>`

   On failure the block is not recorded, and `failures` is incremented.

**Live `iptables` setup.** Done for both families: create the `MIRAGE` chain, flush it (leftovers from a crash), and insert the `INPUT` jump unless it is present. Startup fails if that doesn't work.

**Cleanup.** `flush()` (at shutdown) removes everything Mirage added. In dry-run mode, commands are logged with a `[dry-run]` prefix and nothing runs.

## Evidence formats

### `events.jsonl`

One JSON object per line, with sorted keys:

```json
{"event": {"port": 2121, "pw_fp": "4352baa6fb7af280", "pw_len": 18, "src": "198.51.100.7", "svc": "ftp", "type": "auth", "user": "admin"},
 "hash": "<64 hex>", "prev": "<64 hex>", "ts": 1765300000.123}
```

```
hash = SHA-256( json.dumps({"event": …, "prev": …, "ts": …}, sort_keys=True) )
prev = previous record's hash, or "0"*64 for the first record
```

**Recovery.** At startup, `scan()` validates the chain. If the last line is incomplete (a crash mid-write):

- If it parses as a complete record, it is adopted and its newline added.
- Otherwise a newline is added and a `vault_recovery` record holding the fragment's hash is appended, so the verifier can accept that one unreadable line as a documented crash artefact.

Any other unreadable line, or a broken link, makes the daemon refuse to start.

### `events.jsonl.checkpoints` (format v2)

```json
{"cert": "<sha256 of signing cert DER>", "head": "<chain head>", "n": 120,
 "prev_cp": "<sha256 of previous checkpoint line>", "seq": 24, "sig": "<base64>", "ts": 1765300000.5, "v": 2}
```

The signature is `openssl dgst -sha256 -sign` over the canonical JSON (sorted keys, no whitespace) of every field except `sig`.

- **When written:**
  - when `n − signed_n ≥ checkpoint_every`
  - when the oldest unsigned record is `checkpoint_interval` seconds old
  - at shutdown (skipped if nothing is unsigned)
- **Anchors.** The same line is appended to `checkpoint_mirror` and, if enabled, sent to syslog with the tag `mirage-checkpoint`.
- **Consistency.** A checkpoints file that claims more records than the log has stops the daemon.
- **Legacy format.** Version 1 lines (`<n> <head> <sig>` from versions before 0.2) are still accepted by `mirage verify --pubkey`.

### Verification algorithm (`verify.py`)

1. Walk the log from genesis, checking each record's digest and `prev` link and recording the head after every record. Recovery fragments are accepted only when followed by a matching `vault_recovery` record.
2. For each checkpoint, in order:
   - Check that `seq` is contiguous and `prev_cp` equals the hash of the previous line.
   - Check that `n` is within the log and `head` equals the chain head at `n`.
   - Resolve `certs/<cert>.crt`: its fingerprint must match, and it must be a non-CA certificate with `digitalSignature`.
   - Verify the signature with its public key.
3. For each certificate used:
   - Verify the chain to the trusted CA (`-x509_strict`) at the first and last time it signed.
   - Check revocation *now* against the CRL. Revoked fails the check; a missing or expired CRL produces a warning.
4. Compare the anchors: every anchored checkpoint must exist in the log with identical content. A missing one means `TRUNCATED`, a different one `ANCHOR MISMATCH`.
5. Records after the last checkpoint produce a warning, or a failure with `--strict` (`UNSIGNED TAIL`).

### Archives (`*.marc`)

```
MIRAGEARC1 {"cipher":"aes-256-ctr","created":…,"files":{"events.jsonl":{"sha256":…,"size":…},…},
            "format":1,"iterations":600000,"kdf":"pbkdf2-sha256","mac":"hmac-sha256","mac_salt":"<hex>"}\n
<openssl enc -aes-256-ctr -pbkdf2 -iter 600000 -md sha256 output (with its own salt)>
<HMAC-SHA256(PBKDF2(passphrase, mac_salt, 600000), header line ‖ ciphertext)>
```

Opening runs in this order:

1. Parse the header (at most 64 KiB).
2. Compute and compare the MAC in constant time. **Nothing is decrypted before this succeeds.**
3. Decrypt.
4. Iterate the tar: every member must be a regular file whose name is a plain base name listed in the manifest, seen once, with matching size and SHA-256.
5. Write each file with `O_EXCL` into an empty output directory.
6. Fail if any manifest file is missing.

## PKI (`pki.py`)

```
CA directory (offline)             Sensor /etc/mirage/pki (0700)          Verifier
  ca.key   (P-384, encrypted)        signing.key  (0400, P-256)             ca.crt
  ca.crt   (10 years)                signing.crt  (current)                 crl.pem
  openssl.cnf, index.txt, serial,    certs/<sha256>.crt (all, incl. old)    certs/
  crlnumber, issued/, crl.pem        ca.crt, crl.pem
```

| Certificate | Extensions |
|---|---|
| Root CA | `basicConstraints = critical, CA:TRUE, pathlen:0`; `keyUsage = critical, keyCertSign, cRLSign`; SKI/AKI |
| Signing | `basicConstraints = critical, CA:FALSE`; `keyUsage = critical, digitalSignature, nonRepudiation`; `subjectAltName = DNS:<sensor>, URI:urn:mirage:sensor:<sensor>` plus any extra `--dns`; SKI/AKI. Default validity 365 days. |

The CA uses `copy_extensions = none`, so a CSR can't smuggle in extensions such as `CA:TRUE`.

**Passphrases.** These reach OpenSSL only through `-pass env:MIRAGE_PKI_PASSPHRASE` in the child process's environment, never on argv.

**Rotation.** `request` makes `signing.key.new` and a CSR; `install` checks that the certificate matches the pending key and chains to the CA, stores it as `certs/<fp>.crt`, swaps the key in and deletes the old key. `rotate` and `issue` do all three on a single host. Old certificates stay in `certs/`, so checkpoints signed before the rotation still verify.

**Revocation.** `revoke` updates the CA database and regenerates the CRL (valid for 30 days by default). `crl --publish-to` refreshes it. The daemon refuses to start with a revoked or expired certificate, and `mirage verify` fails on a revoked one.

## Health file

The health file is written atomically (temporary file, then `os.replace`, mode `0640`):

```json
{"status": "ok|degraded|failed", "time": 1765300000.0, "pid": 1234, "uptime": 12.5, "problems": [],
 "components": {"decoys": {...}, "sensor": {...}, "queue": {...}, "profiler": {...}, "ips": {...}, "vault": {...}}}
```

| Status | Causes |
|---|---|
| `degraded` | Sensor not running, dropped events, firewall command failures, certificate expiring soon |
| `failed` | A fatal error, or the daemon has stopped |

`mirage health` also reports `failed` (exit 2) if the file is older than `--max-age` (default 30 s): a hung daemon stops updating it.

## Design decisions and trade-offs

**Standard library plus system OpenSSL, no Python dependencies.**

- *For:* nothing to vendor or pin, a small supply-chain surface, and easy auditing on hardened hosts.
- *Against:* cryptography goes through the `openssl` CLI (process start-up cost, parsing its output) rather than a library API.
- *Mitigation:* signing happens once per checkpoint, not per record, so the overhead is small. Switching to the `cryptography` package would be a contained change in `checkpoint.py`, `pki.py` and `archive.py`.

**Encrypt-then-MAC built from AES-CTR and HMAC, instead of an AEAD such as AES-GCM.**

- *Why:* `openssl enc` does not support AEAD modes, and the stdlib has no AES. Encrypt-then-MAC with independent keys is a standard, provably sound construction, and it lets the MAC be checked before any decryption.
- *Against:* two key derivations and a custom container format.
- *Alternative:* `age` or GPG would add an external tool and its key management. The format carries a version field so it can be replaced later.

**Blocking requires a completed handshake.**

- *Why:* SYN-only evidence can be forged by anyone, which would let an attacker make Mirage block arbitrary addresses, including the operator's own. Requiring a handshake removes off-path spoofing.
- *Cost:* pure SYN scanners are profiled and logged but not blocked unless the operator opts into short `syn_block_ttl` blocks.

**SYN events are not written to the evidence log.**

- *Why:* a SYN flood would otherwise fill the disk and the chain.
- *Cost:* port-scan evidence is reflected in the `ports_seen` of later decisions, not as individual records.

**Bounded queue that drops on overflow.**

- *Why:* availability and bounded memory are chosen over completeness under flood.
- *Mitigation:* drops are counted and make the health status `degraded`.

**Root process with a reduced capability set, instead of an unprivileged user.**

- *Why:* `tcpdump` and netfilter need `CAP_NET_RAW` and `CAP_NET_ADMIN`. Running as root with a bounding set and a strict systemd sandbox is simpler to deploy correctly than ambient capabilities across tcpdump's own privilege dropping.
- *Hardening:* `CAP_LINUX_IMMUTABLE` is deliberately withheld, so even the daemon cannot remove `chattr +a` from its evidence.
- *Cost:* the daemon can read its signing key. This is the documented "root on the sensor can sign" limit, and it is why anchors and an offline CA matter.

**Certificate fingerprints in each checkpoint, and verification at signing time.**

- *Why:* keys can be rotated without invalidating history, and verifiers can still tell which identity signed what.
- *Revocation:* checked against the *current* CRL. A revoked certificate fails verification even for earlier checkpoints, the conservative choice after a key compromise. Re-establish trust in earlier history from off-host anchors.

**No TLS server or client certificates.**

- *Why:* Mirage has no TLS endpoint. The decoys deliberately emulate plaintext legacy services, and there is no management API. Issuing unused TLS certificates would add key material without a security benefit.
- *Extensibility:* the PKI can issue such certificates if an endpoint is added (for example, authenticated remote anchor shipping).

**Hand-tuned logistic model.**

- *Why:* it is transparent and explainable (every decision records the score and the label), and it is cheap.
- *Cost:* untuned accuracy. Calibration on labelled traffic is on the roadmap.
