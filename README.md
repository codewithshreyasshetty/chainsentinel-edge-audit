# ChainSentinel — Verifiable Edge Telemetry & Tamper-Evident Audit Trail

IoT/Edge + cybersecurity project: a fleet of edge devices streams sensor
telemetry to a gateway that only trusts **cryptographically signed** readings,
then seals them into a **Merkle-tree + hash-chained ledger** so any later
edit to stored data is provably detectable. Synthetic data only, Python
standard library only — no dependencies.

**Live dashboard:** https://codewithshreyasshetty.github.io/chainsentinel-edge-audit/

## Why this matters

Edge telemetry feeds billing, safety and compliance decisions, yet it usually
travels as unsigned JSON and lands in a mutable database. That leaves three
holes: a spoofed device can inject readings, a captured message can be
replayed, and an insider can quietly rewrite history. ChainSentinel closes
all three and adds anomaly flags for failing sensors.

## Architecture

```
 edge-00..edge-11                gateway                          ledger
 ┌──────────────┐  signed   ┌──────────────────────────────┐  ┌────────────────┐
 │ sensor +     │ envelope  │ 1 revoked?  2 HMAC valid?    │  │ batch of 64    │
 │ per-device   ├──────────▶│ 3 seq > last (anti-replay)   ├─▶│ Merkle root    │
 │ HMAC key,    │           │ 4 fresh timestamp (±300 s)   │  │ block hash     │
 │ monotonic seq│           │ 5 metric in physical range   │  │ prev_hash link │
 └──────────────┘           │ 6 spike / stuck-sensor flags │  └────────────────┘
                            └──────────────────────────────┘   inclusion proof:
                                                                 6 hashes / event
```

- **Device identity** — each device holds its own HMAC-SHA256 key; every
  envelope carries `device_id`, a monotonic `seq`, a timestamp, a
  `key_version` (rotation supported) and the signature over canonical JSON.
  Verification uses `hmac.compare_digest`.
- **Gateway checks, in order** — revocation → known device/key → signature →
  anti-replay sequence → freshness window → physical metric ranges
  (NaN and unknown metrics rejected) → anomaly detection (rolling z-score
  spike, stuck-sensor run). Anomalous-but-authentic readings are *flagged*,
  not dropped, so operators still see them in the audit trail.
- **Tamper-evident ledger** — accepted events are batched (64/batch); each
  batch's Merkle root goes into a block chained to the previous block hash.
  Proving one event is untouched costs **6 hashes** (log₂64), not a scan of
  the whole batch. Editing any stored event breaks its inclusion proof, the
  batch root and the chain.

Design notes and threat model: [docs/architecture.md](docs/architecture.md).

## Measured results (real run, `python -m chainsentinel.demo`)

Deterministic synthetic fleet: 12 devices × 60 rounds, with a stuck sensor,
a vibration spike and 6 injected attacks.

| Metric | Result |
| --- | --- |
| Events sealed | 720 in 12 blocks |
| Accepted / flagged / rejected | 716 / 4 / 6 |
| Attacks rejected | replay, forged payload, stale timestamp, revoked device, unknown device, impossible metric — 6/6, each with its exact reason |
| Chain verification | valid |
| Inclusion proof before tamper | valid (6 hashes) |
| Inclusion proof after editing 1 stored value | **invalid** |
| Ingest + verify throughput | ~4,228 events/s (5,000 events, local benchmark) |

## Run it

```bash
python -m chainsentinel.demo        # fleet demo + attacks + benchmark (JSON)
python -m unittest discover -s tests -v   # 30 tests
```

Requires Python 3.10+. No packages to install.

## Tests (30, all passing)

Gateway: valid accept, replay, forged payload, wrong key, unknown device,
revoked device, stale timestamp, impossible/unknown/NaN metrics, key
rotation, duplicate enrolment, spike flag, stuck-sensor flag.
Merkle: empty/single leaf, proof verifies at every index for sizes
2/3/5/16/64/65, logarithmic proof length, tampered leaf, root sensitivity.
Ledger: chain verification, prev-hash linking, edited event/metadata breaks
chain, inclusion proof round-trip and tamper rejection. Demo: all attacks
rejected with exact reasons, tamper evidence, benchmark sanity.

## Security notes / honest limits

- Demo keys are derived from the device id **for reproducibility only**;
  production devices need provisioned keys (secure element / KMS) and the
  gateway key store needs HSM/KMS backing. See `.env.example`.
- HMAC proves a reading came from a key holder; it does not give
  non-repudiation to third parties (that needs asymmetric signatures, e.g.
  Ed25519 per device — the envelope format already carries `key_version`
  for that migration).
- The ledger is tamper-**evident**, not tamper-proof: anchor the head block
  hash externally (transparency log / periodic notarisation) to stop a
  full-history rewrite.
- Synthetic data only; no real devices, locations or personal data.
