"""ChainSentinel core: signed edge telemetry + tamper-evident audit ledger.

Synthetic-data demo system. Standard library only.

Pipeline:
  edge device --(HMAC-SHA256 signed envelope, monotonic seq)--> gateway
  gateway: registry/revocation check -> signature -> anti-replay ->
           freshness window -> range checks -> anomaly flags
  accepted events are batched; each batch gets a Merkle root and is sealed
  into a hash-chained ledger block, so any later edit to a stored event
  breaks its Merkle inclusion proof and the block hash.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import statistics
from dataclasses import dataclass, field

FRESHNESS_WINDOW_S = 300
BATCH_SIZE = 64
# Plausible physical ranges for the synthetic sensors (defence in depth:
# a validly signed but impossible reading is still rejected).
METRIC_RANGES = {
    "temperature_c": (-40.0, 85.0),
    "humidity_pct": (0.0, 100.0),
    "vibration_mm_s": (0.0, 50.0),
    "battery_pct": (0.0, 100.0),
}


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------- devices
@dataclass
class Device:
    device_id: str
    key: bytes
    key_version: int = 1
    seq: int = 0

    def sign(self, metrics: dict, ts: float) -> dict:
        self.seq += 1
        envelope = {
            "device_id": self.device_id,
            "seq": self.seq,
            "ts": ts,
            "key_version": self.key_version,
            "metrics": metrics,
        }
        envelope["sig"] = hmac.new(
            self.key, canonical(envelope), hashlib.sha256
        ).hexdigest()
        return envelope


class Registry:
    """Device enrolment, key rotation and revocation (gateway side)."""

    def __init__(self) -> None:
        self._keys: dict[str, dict[int, bytes]] = {}
        self._revoked: set[str] = set()

    def enrol(self, device_id: str, key: bytes) -> None:
        if device_id in self._keys:
            raise ValueError(f"device already enrolled: {device_id}")
        self._keys[device_id] = {1: key}

    def rotate_key(self, device_id: str, new_key: bytes) -> int:
        versions = self._keys[device_id]
        version = max(versions) + 1
        versions[version] = new_key
        return version

    def revoke(self, device_id: str) -> None:
        self._revoked.add(device_id)

    def is_revoked(self, device_id: str) -> bool:
        return device_id in self._revoked

    def key_for(self, device_id: str, version: int) -> bytes | None:
        return self._keys.get(device_id, {}).get(version)


# ---------------------------------------------------------------- anomaly
class AnomalyDetector:
    """Per-device rolling z-score spike + stuck-sensor detection."""

    def __init__(self, window: int = 50, z_threshold: float = 4.0,
                 stuck_run: int = 8) -> None:
        self.window = window
        self.z_threshold = z_threshold
        self.stuck_run = stuck_run
        self._history: dict[tuple[str, str], list[float]] = {}

    def check(self, device_id: str, metrics: dict) -> list[str]:
        flags: list[str] = []
        for name, value in metrics.items():
            hist = self._history.setdefault((device_id, name), [])
            if len(hist) >= 10:
                mean = statistics.fmean(hist)
                stdev = statistics.pstdev(hist)
                if stdev > 0 and abs(value - mean) / stdev > self.z_threshold:
                    flags.append(f"spike:{name}")
            if len(hist) >= self.stuck_run - 1 and all(
                v == value for v in hist[-(self.stuck_run - 1):]
            ):
                flags.append(f"stuck:{name}")
            hist.append(value)
            del hist[:-self.window]
        return flags


# ---------------------------------------------------------------- gateway
@dataclass
class Verdict:
    status: str            # accepted | flagged | rejected
    reason: str = ""
    flags: list[str] = field(default_factory=list)


class Gateway:
    def __init__(self, registry: Registry) -> None:
        self.registry = registry
        self.detector = AnomalyDetector()
        self._last_seq: dict[str, int] = {}
        self.pending: list[dict] = []
        self.stats = {"accepted": 0, "flagged": 0, "rejected": 0}
        self.rejection_reasons: dict[str, int] = {}

    def _reject(self, reason: str) -> Verdict:
        self.stats["rejected"] += 1
        self.rejection_reasons[reason] = self.rejection_reasons.get(reason, 0) + 1
        return Verdict("rejected", reason)

    def ingest(self, envelope: dict, now: float) -> Verdict:
        device_id = envelope.get("device_id", "")
        if self.registry.is_revoked(device_id):
            return self._reject("revoked_device")
        key = self.registry.key_for(device_id, envelope.get("key_version", 1))
        if key is None:
            return self._reject("unknown_device_or_key")
        signed = {k: v for k, v in envelope.items() if k != "sig"}
        expected = hmac.new(key, canonical(signed), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, str(envelope.get("sig", ""))):
            return self._reject("bad_signature")
        if envelope["seq"] <= self._last_seq.get(device_id, 0):
            return self._reject("replay_or_out_of_order")
        if abs(now - envelope["ts"]) > FRESHNESS_WINDOW_S:
            return self._reject("stale_timestamp")
        for name, value in envelope["metrics"].items():
            lo_hi = METRIC_RANGES.get(name)
            if lo_hi is None or not isinstance(value, (int, float)) \
                    or math.isnan(value) or not lo_hi[0] <= value <= lo_hi[1]:
                return self._reject(f"metric_out_of_range:{name}")
        self._last_seq[device_id] = envelope["seq"]
        flags = self.detector.check(device_id, envelope["metrics"])
        self.pending.append(envelope)
        if flags:
            self.stats["flagged"] += 1
            return Verdict("flagged", "anomaly", flags)
        self.stats["accepted"] += 1
        return Verdict("accepted")


# ---------------------------------------------------------------- merkle
def leaf_hash(envelope: dict) -> str:
    return sha256_hex(canonical(envelope))


def merkle_root(leaves: list[str]) -> str:
    if not leaves:
        return sha256_hex(b"empty")
    level = list(leaves)
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [
            sha256_hex(bytes.fromhex(level[i]) + bytes.fromhex(level[i + 1]))
            for i in range(0, len(level), 2)
        ]
    return level[0]


def merkle_proof(leaves: list[str], index: int) -> list[tuple[str, str]]:
    """Sibling hashes bottom-up; side is 'L' or 'R' relative to the node."""
    proof: list[tuple[str, str]] = []
    level = list(leaves)
    idx = index
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        if idx % 2 == 0:
            proof.append((level[idx + 1], "R"))
        else:
            proof.append((level[idx - 1], "L"))
        level = [
            sha256_hex(bytes.fromhex(level[i]) + bytes.fromhex(level[i + 1]))
            for i in range(0, len(level), 2)
        ]
        idx //= 2
    return proof


def verify_proof(leaf: str, proof: list[tuple[str, str]], root: str) -> bool:
    node = leaf
    for sibling, side in proof:
        pair = (sibling, node) if side == "L" else (node, sibling)
        node = sha256_hex(bytes.fromhex(pair[0]) + bytes.fromhex(pair[1]))
    return hmac.compare_digest(node, root)


# ---------------------------------------------------------------- ledger
@dataclass
class Block:
    index: int
    prev_hash: str
    merkle_root: str
    event_count: int
    sealed_at: float
    block_hash: str = ""

    def compute_hash(self) -> str:
        return sha256_hex(canonical({
            "index": self.index,
            "prev_hash": self.prev_hash,
            "merkle_root": self.merkle_root,
            "event_count": self.event_count,
            "sealed_at": self.sealed_at,
        }))


class Ledger:
    """Hash-chained batches of telemetry events (verifiable audit trail)."""

    def __init__(self) -> None:
        self.blocks: list[Block] = []
        self.batches: list[list[dict]] = []

    def seal(self, events: list[dict], sealed_at: float) -> Block:
        root = merkle_root([leaf_hash(e) for e in events])
        prev = self.blocks[-1].block_hash if self.blocks else "0" * 64
        block = Block(len(self.blocks), prev, root, len(events), sealed_at)
        block.block_hash = block.compute_hash()
        self.blocks.append(block)
        self.batches.append(list(events))
        return block

    def verify_chain(self) -> bool:
        prev = "0" * 64
        for block, events in zip(self.blocks, self.batches):
            if block.prev_hash != prev:
                return False
            if block.block_hash != block.compute_hash():
                return False
            if block.merkle_root != merkle_root([leaf_hash(e) for e in events]):
                return False
            if block.event_count != len(events):
                return False
            prev = block.block_hash
        return True

    def inclusion_proof(self, block_index: int, event_index: int):
        leaves = [leaf_hash(e) for e in self.batches[block_index]]
        return merkle_proof(leaves, event_index)

    def verify_inclusion(self, block_index: int, event_index: int,
                         event: dict | None = None) -> bool:
        block = self.blocks[block_index]
        event = event if event is not None else self.batches[block_index][event_index]
        proof = self.inclusion_proof(block_index, event_index)
        return verify_proof(leaf_hash(event), proof, block.merkle_root)
