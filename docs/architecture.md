# Architecture reference

This document describes Project Mirage's internal components and data formats in more detail than the [README](../README.md). It reflects the code in `src/mirage/` as it stands.

## Concurrency model

`daemon.py` runs one `asyncio` event loop with:

- four `asyncio.start_server` listeners (one per decoy), each handling connections concurrently
- a `syn_sensor` task that reads `tcpdump` output line by line
- a `reaper` task that expires blocks every 5 seconds
- the main consumer loop, which takes events from a shared `asyncio.Queue`

Blocking work (file appends, `openssl` and firewall subprocesses) runs through `asyncio.to_thread`, so slow I/O doesn't stall the decoys. `Vault.append` is protected by a `threading.Lock`.

## Event schema

All producers emit plain dictionaries.

| `type` | Producer | Fields |
|---|---|---|
| `connect` | decoys | `src`, `port`, `svc` |
| `auth` | FTP, Telnet decoys | `src`, `port`, `svc`, `user`, `pw` |
| `fingerprint` | SSH decoy | `src`, `port`, `svc`, `fp` (client identification line) |
| `fingerprint` | HTTP decoy | `src`, `port`, `svc`, `fp` (`User-Agent` header line + request line) |
| `syn` | sensor | `src`, `port` (not written to the vault) |
| `ips_block` | orchestrator | `src`, `ttl`, `label`, `score`, `ports_seen` (written to the vault after a block) |

## Decoy protocol behaviour

| Service | Port | Behaviour |
|---|---|---|
| SSH | 2222 | Sends `SSH-2.0-OpenSSH_5.3`, reads one line (the client ident string) as a fingerprint, then closes. No key exchange. |
| FTP | 2121 | `220` banner; `USER` → `331`; `PASS` → logs credentials, tarpit delay, `530`; `QUIT` closes; anything else → `500`. |
| Telnet | 2323 | Fake Ubuntu `login:` prompt → `Password:` → logs credentials, tarpit delay, `Login incorrect`, repeats. |
| HTTP | 8080 | Reads headers until a blank line, fingerprints the `User-Agent` and request line, and returns a static "Router Admin" page. |

Each read times out after 15 s. Every handler sleeps for the source's tarpit delay before its first reply.

## Scoring

See the README's [Behavioral threat profiling](../README.md#behavioral-threat-profiling) section for the features and weights. Implementation notes:

- Profiles live in a `defaultdict(Profile)` keyed by source IP and are never evicted.
- `rate` and `regular` use only `connect`, `syn` and `auth` timestamps (`deque(maxlen=200)`).
- `regular` stays at 0 until at least 6 timed events exist (5 gaps).
- `tarpit_delay(src)` uses the **last computed score** for the source. Because events are processed asynchronously from the queue, a connection's delay reflects the score before that connection's own `connect` event was processed.

## Enforcement

`IPS.block(ip)`:

1. Validates `ip` with `ipaddress.ip_address` (raises `ValueError` otherwise).
2. Returns `0` if the address is safe-listed or already blocked.
3. Computes `ttl = min(300 × 4^strikes, 86400)` and increments the strike count. Strikes are never reset while the daemon runs.
4. Issues one of:
   - `iptables -A MIRAGE -s <ip> -j DROP`
   - `firewall-cmd --add-rich-rule=rule family="ipv4" source address="<ip>" drop --timeout=<ttl>`

In live `iptables` mode the constructor creates the `MIRAGE` chain and inserts `-j MIRAGE` at position 1 of `INPUT` if it is missing. `reap()` deletes expired `iptables` rules, and `flush()` empties the chain on shutdown. In dry-run mode every command is printed with a `[dry-run]` prefix and nothing runs.

## Evidence formats

### `events.jsonl`

One JSON object per line, with sorted keys:

```json
{"event": {"port": 2121, "pw": "synthetic-1", "src": "192.0.2.10", "svc": "ftp", "type": "auth", "user": "test"},
 "hash": "…64 hex…", "prev": "…64 hex…", "ts": 1700000000.123}
```

```
hash = SHA-256( json.dumps({"event": …, "prev": …, "ts": …}, sort_keys=True) )
prev = hash of the previous record, or "0"*64 for the first record
```

### `events.jsonl.checkpoints`

One line per checkpoint:

```
<number of records> <chain head hash> <base64 RSA-SHA256 signature over the ASCII head hash>
```

A checkpoint is written every 5 appended records and on shutdown. Shutdown can repeat the last checkpoint if no records were added since.

### Verification algorithm (`verify.py`)

1. Walk the log from genesis. For each record, check that `prev` matches the running head and that the recomputed digest matches `hash`.
2. For each checkpoint, check that the stated head equals the chain head at that record count.
3. Verify each signature with `openssl dgst -sha256 -verify <pub>`.

## PKI layout (`scripts/setup_pki.sh`)

```
/opt/mirage/pki/
  ca.key / ca.crt        Root CA (RSA-4096, 365 days)
  mirage.key             vault signing key (RSA-2048)       <- used by mirage.py --key
  mirage.csr / mirage.crt  CA-signed certificate (180 days)
  mirage.pub             public key extracted from mirage.crt  <- used by verify.py
```

All files are created with `umask 0077`. `verify.py` checks signatures against the extracted public key. It does not validate the certificate chain itself; `setup_pki.sh` does that once with `openssl verify` at creation time.
