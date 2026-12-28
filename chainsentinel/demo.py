"""Deterministic synthetic demo: fleet telemetry + injected attacks.

Run:  python -m chainsentinel.demo
"""
from __future__ import annotations

import copy
import hashlib
import json
import random
import time

from .core import BATCH_SIZE, Device, Gateway, Ledger, Registry

NOW = 1_767_000_000.0  # fixed synthetic clock for reproducibility


def device_key(device_id: str) -> bytes:
    # Demo-only key derivation. Real deployments provision per-device keys
    # from a secure element / KMS and never derive them from the device id.
    return hashlib.sha256(f"demo-key:{device_id}".encode()).digest()


def build_fleet(n_devices: int = 12):
    registry = Registry()
    devices = []
    for i in range(n_devices):
        device_id = f"edge-{i:02d}"
        registry.enrol(device_id, device_key(device_id))
        devices.append(Device(device_id, device_key(device_id)))
    return registry, devices


def normal_metrics(rng: random.Random) -> dict:
    return {
        "temperature_c": round(rng.gauss(31.0, 1.5), 2),
        "humidity_pct": round(rng.gauss(55.0, 4.0), 2),
        "vibration_mm_s": round(abs(rng.gauss(1.2, 0.3)), 3),
        "battery_pct": round(rng.uniform(60.0, 100.0), 1),
    }


def run_demo(rounds: int = 60, seed: int = 42) -> dict:
    rng = random.Random(seed)
    registry, devices = build_fleet()
    gateway = Gateway(registry)
    ledger = Ledger()
    captured = None

    for r in range(rounds):
        for device in devices:
            metrics = normal_metrics(rng)
            if device.device_id == "edge-03" and r >= rounds - 10:
                metrics["temperature_c"] = 31.0  # stuck sensor
            if device.device_id == "edge-07" and r == rounds - 1:
                metrics["vibration_mm_s"] = 18.0  # spike
            envelope = device.sign(metrics, NOW)
            if captured is None:
                captured = copy.deepcopy(envelope)
            gateway.ingest(envelope, NOW)
            if len(gateway.pending) >= BATCH_SIZE:
                ledger.seal(gateway.pending, NOW)
                gateway.pending = []

    # --- injected attacks (all must be rejected) ---
    attacks = {}
    attacks["replay"] = gateway.ingest(copy.deepcopy(captured), NOW).reason

    forged = devices[0].sign(normal_metrics(rng), NOW)
    forged["metrics"]["temperature_c"] = 84.0  # edited after signing
    attacks["forged_payload"] = gateway.ingest(forged, NOW).reason

    stale = devices[1].sign(normal_metrics(rng), NOW - 3600)
    attacks["stale_timestamp"] = gateway.ingest(stale, NOW).reason

    registry.revoke("edge-11")
    revoked = devices[11].sign(normal_metrics(rng), NOW)
    attacks["revoked_device"] = gateway.ingest(revoked, NOW).reason

    unknown = Device("edge-99", device_key("edge-99"))
    attacks["unknown_device"] = gateway.ingest(
        unknown.sign(normal_metrics(rng), NOW), NOW).reason

    impossible = devices[2].sign(
        {**normal_metrics(rng), "humidity_pct": 140.0}, NOW)
    attacks["impossible_metric"] = gateway.ingest(impossible, NOW).reason

    if gateway.pending:
        ledger.seal(gateway.pending, NOW)
        gateway.pending = []

    # --- tamper evidence: edit a stored event after sealing ---
    chain_before = ledger.verify_chain()
    proof_before = ledger.verify_inclusion(0, 0)
    tampered = copy.deepcopy(ledger.batches[0][0])
    tampered["metrics"]["temperature_c"] = 0.0
    proof_after_tamper = ledger.verify_inclusion(0, 0, event=tampered)
    proof_len = len(ledger.inclusion_proof(0, 0))

    return {
        "devices": len(devices),
        "rounds": rounds,
        "gateway_stats": gateway.stats,
        "rejection_reasons": gateway.rejection_reasons,
        "attacks": attacks,
        "blocks_sealed": len(ledger.blocks),
        "events_sealed": sum(b.event_count for b in ledger.blocks),
        "chain_valid": chain_before,
        "inclusion_proof_valid": proof_before,
        "inclusion_proof_after_tamper": proof_after_tamper,
        "proof_length_hashes": proof_len,
        "head_block_hash": ledger.blocks[-1].block_hash[:16] + "...",
    }


def benchmark(n_events: int = 5000) -> dict:
    rng = random.Random(7)
    registry, devices = build_fleet()
    gateway = Gateway(registry)
    envelopes = [
        devices[i % len(devices)].sign(normal_metrics(rng), NOW)
        for i in range(n_events)
    ]
    start = time.perf_counter()
    for envelope in envelopes:
        gateway.ingest(envelope, NOW)
    elapsed = time.perf_counter() - start
    return {
        "events": n_events,
        "ingest_verify_seconds": round(elapsed, 4),
        "events_per_second": round(n_events / elapsed),
    }


if __name__ == "__main__":
    print(json.dumps(run_demo(), indent=2))
    print(json.dumps(benchmark(), indent=2))
