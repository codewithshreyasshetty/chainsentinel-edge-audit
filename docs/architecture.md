# ChainSentinel architecture & threat model

## Components

| Component | File | Responsibility |
| --- | --- | --- |
| Device | `chainsentinel/core.py` (`Device`) | Signs telemetry envelopes with its per-device HMAC key and a monotonic sequence number |
| Registry | `chainsentinel/core.py` (`Registry`) | Enrolment, key versions/rotation, revocation list |
| Gateway | `chainsentinel/core.py` (`Gateway`) | Ordered validation pipeline + anomaly flags + stats |
| Anomaly detector | `chainsentinel/core.py` (`AnomalyDetector`) | Rolling z-score spike and stuck-sensor detection per device/metric |
| Merkle tree | `chainsentinel/core.py` (`merkle_root/proof`, `verify_proof`) | Batch commitment and O(log n) inclusion proofs |
| Ledger | `chainsentinel/core.py` (`Ledger`, `Block`) | Hash-chained sealed batches, chain verification |
| Demo | `chainsentinel/demo.py` | Deterministic synthetic fleet, injected attacks, benchmark |

## Threat model

| Threat | Defence | Where |
| --- | --- | --- |
| Spoofed device injecting readings | Per-device HMAC key; unknown device/key rejected | `Gateway.ingest` steps 1–2 |
| Payload edited in transit | Signature over canonical JSON, constant-time compare | step 2 |
| Replay of a captured envelope | Monotonic per-device `seq`, must exceed last accepted | step 3 |
| Delayed / backdated readings | ±300 s freshness window | step 4 |
| Compromised device sending impossible values | Physical range checks, NaN/unknown-metric rejection | step 5 |
| Failing sensor (spike, stuck value) | Flagged into the audit trail, not silently dropped | step 6 |
| Stolen device | Revocation list checked before signature work | `Registry.revoke` |
| Key compromise | Versioned keys; rotate without re-enrolling | `Registry.rotate_key` |
| Insider edits stored history | Merkle root per batch + hash-chained blocks; edits break proofs and chain | `Ledger.verify_chain` |

## What this does not solve

- **Non-repudiation:** HMAC is symmetric — the gateway could forge a device
  reading. Use per-device Ed25519 signatures when third-party proof matters.
- **Full-history rewrite:** an attacker controlling the whole ledger can
  rebuild it. Anchor head hashes externally (transparency log) to detect it.
- **Availability:** no rate limiting or DoS handling in this demo gateway;
  add per-device quotas before exposing it to a network.
- **Clock trust:** the freshness window assumes roughly synced device clocks;
  the sequence number is the primary anti-replay control.
