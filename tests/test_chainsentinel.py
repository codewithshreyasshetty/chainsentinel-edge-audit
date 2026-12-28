import copy
import hashlib
import unittest

from chainsentinel.core import (
    Device,
    Gateway,
    Ledger,
    Registry,
    leaf_hash,
    merkle_proof,
    merkle_root,
    verify_proof,
)
from chainsentinel.demo import NOW, benchmark, run_demo

KEY = hashlib.sha256(b"test-key").digest()
METRICS = {
    "temperature_c": 30.0,
    "humidity_pct": 50.0,
    "vibration_mm_s": 1.0,
    "battery_pct": 90.0,
}


def make_gateway():
    registry = Registry()
    registry.enrol("edge-00", KEY)
    return registry, Gateway(registry), Device("edge-00", KEY)


class TestGateway(unittest.TestCase):
    def test_valid_envelope_accepted(self):
        _, gw, dev = make_gateway()
        self.assertEqual(gw.ingest(dev.sign(dict(METRICS), NOW), NOW).status,
                         "accepted")

    def test_replay_rejected(self):
        _, gw, dev = make_gateway()
        env = dev.sign(dict(METRICS), NOW)
        gw.ingest(env, NOW)
        verdict = gw.ingest(copy.deepcopy(env), NOW)
        self.assertEqual(verdict.reason, "replay_or_out_of_order")

    def test_forged_payload_rejected(self):
        _, gw, dev = make_gateway()
        env = dev.sign(dict(METRICS), NOW)
        env["metrics"]["temperature_c"] = 84.0
        self.assertEqual(gw.ingest(env, NOW).reason, "bad_signature")

    def test_wrong_key_rejected(self):
        _, gw, _ = make_gateway()
        impostor = Device("edge-00", hashlib.sha256(b"other").digest())
        env = impostor.sign(dict(METRICS), NOW)
        self.assertEqual(gw.ingest(env, NOW).reason, "bad_signature")

    def test_unknown_device_rejected(self):
        _, gw, _ = make_gateway()
        env = Device("edge-99", KEY).sign(dict(METRICS), NOW)
        self.assertEqual(gw.ingest(env, NOW).reason, "unknown_device_or_key")

    def test_revoked_device_rejected(self):
        registry, gw, dev = make_gateway()
        registry.revoke("edge-00")
        env = dev.sign(dict(METRICS), NOW)
        self.assertEqual(gw.ingest(env, NOW).reason, "revoked_device")

    def test_stale_timestamp_rejected(self):
        _, gw, dev = make_gateway()
        env = dev.sign(dict(METRICS), NOW - 3600)
        self.assertEqual(gw.ingest(env, NOW).reason, "stale_timestamp")

    def test_impossible_metric_rejected(self):
        _, gw, dev = make_gateway()
        env = dev.sign({**METRICS, "humidity_pct": 140.0}, NOW)
        self.assertTrue(gw.ingest(env, NOW).reason.startswith(
            "metric_out_of_range"))

    def test_unknown_metric_rejected(self):
        _, gw, dev = make_gateway()
        env = dev.sign({**METRICS, "co2_ppm": 400.0}, NOW)
        self.assertTrue(gw.ingest(env, NOW).reason.startswith(
            "metric_out_of_range"))

    def test_nan_metric_rejected(self):
        _, gw, dev = make_gateway()
        env = dev.sign({**METRICS, "temperature_c": float("nan")}, NOW)
        self.assertEqual(gw.ingest(env, NOW).status, "rejected")

    def test_key_rotation_old_and_new_versions(self):
        registry, gw, dev = make_gateway()
        gw.ingest(dev.sign(dict(METRICS), NOW), NOW)
        new_key = hashlib.sha256(b"rotated").digest()
        version = registry.rotate_key("edge-00", new_key)
        self.assertEqual(version, 2)
        dev.key, dev.key_version = new_key, version
        self.assertEqual(gw.ingest(dev.sign(dict(METRICS), NOW), NOW).status,
                         "accepted")

    def test_duplicate_enrolment_raises(self):
        registry, _, _ = make_gateway()
        with self.assertRaises(ValueError):
            registry.enrol("edge-00", KEY)

    def test_spike_flagged_not_rejected(self):
        _, gw, dev = make_gateway()
        for i in range(20):
            gw.ingest(dev.sign({**METRICS,
                                "vibration_mm_s": 1.0 + (i % 3) * 0.05}, NOW),
                      NOW)
        verdict = gw.ingest(dev.sign({**METRICS, "vibration_mm_s": 20.0}, NOW),
                            NOW)
        self.assertEqual(verdict.status, "flagged")
        self.assertIn("spike:vibration_mm_s", verdict.flags)

    def test_stuck_sensor_flagged(self):
        _, gw, dev = make_gateway()
        verdict = None
        for _ in range(9):
            verdict = gw.ingest(dev.sign(dict(METRICS), NOW), NOW)
        self.assertIn("stuck:temperature_c", verdict.flags)


class TestMerkle(unittest.TestCase):
    def leaves(self, n):
        return [hashlib.sha256(f"leaf-{i}".encode()).hexdigest()
                for i in range(n)]

    def test_empty_root_is_stable(self):
        self.assertEqual(merkle_root([]), merkle_root([]))

    def test_single_leaf_root_is_leaf(self):
        leaves = self.leaves(1)
        self.assertEqual(merkle_root(leaves), leaves[0])

    def test_proof_verifies_for_every_index(self):
        for n in (2, 3, 5, 16, 64, 65):
            leaves = self.leaves(n)
            root = merkle_root(leaves)
            for i in range(n):
                self.assertTrue(
                    verify_proof(leaves[i], merkle_proof(leaves, i), root),
                    f"n={n} i={i}")

    def test_proof_length_is_logarithmic(self):
        leaves = self.leaves(64)
        self.assertEqual(len(merkle_proof(leaves, 0)), 6)

    def test_tampered_leaf_fails_proof(self):
        leaves = self.leaves(16)
        root = merkle_root(leaves)
        forged = hashlib.sha256(b"forged").hexdigest()
        self.assertFalse(verify_proof(forged, merkle_proof(leaves, 3), root))

    def test_root_changes_when_leaf_changes(self):
        leaves = self.leaves(8)
        changed = leaves[:-1] + [hashlib.sha256(b"x").hexdigest()]
        self.assertNotEqual(merkle_root(leaves), merkle_root(changed))


class TestLedger(unittest.TestCase):
    def sealed(self, batches=3, per_batch=8):
        ledger = Ledger()
        _, _, dev = make_gateway()
        for b in range(batches):
            events = [dev.sign({**METRICS, "temperature_c": 30.0 + i}, NOW)
                      for i in range(per_batch)]
            ledger.seal(events, NOW + b)
        return ledger

    def test_chain_verifies(self):
        self.assertTrue(self.sealed().verify_chain())

    def test_blocks_link_to_previous(self):
        ledger = self.sealed()
        self.assertEqual(ledger.blocks[0].prev_hash, "0" * 64)
        self.assertEqual(ledger.blocks[1].prev_hash,
                         ledger.blocks[0].block_hash)

    def test_edited_stored_event_breaks_chain(self):
        ledger = self.sealed()
        ledger.batches[1][0]["metrics"]["temperature_c"] = 0.0
        self.assertFalse(ledger.verify_chain())

    def test_edited_block_metadata_breaks_chain(self):
        ledger = self.sealed()
        ledger.blocks[1].event_count = 999
        self.assertFalse(ledger.verify_chain())

    def test_inclusion_proof_round_trip(self):
        ledger = self.sealed()
        self.assertTrue(ledger.verify_inclusion(2, 5))

    def test_inclusion_proof_rejects_tampered_event(self):
        ledger = self.sealed()
        tampered = copy.deepcopy(ledger.batches[0][0])
        tampered["metrics"]["battery_pct"] = 100.0
        self.assertFalse(ledger.verify_inclusion(0, 0, event=tampered))

    def test_leaf_hash_depends_on_signature(self):
        _, _, dev = make_gateway()
        env = dev.sign(dict(METRICS), NOW)
        other = copy.deepcopy(env)
        other["sig"] = "0" * 64
        self.assertNotEqual(leaf_hash(env), leaf_hash(other))


class TestDemo(unittest.TestCase):
    def test_demo_attacks_all_rejected(self):
        result = run_demo()
        self.assertEqual(set(result["attacks"].values()), {
            "replay_or_out_of_order", "bad_signature", "stale_timestamp",
            "revoked_device", "unknown_device_or_key",
            "metric_out_of_range:humidity_pct",
        })

    def test_demo_chain_and_tamper_evidence(self):
        result = run_demo()
        self.assertTrue(result["chain_valid"])
        self.assertTrue(result["inclusion_proof_valid"])
        self.assertFalse(result["inclusion_proof_after_tamper"])
        self.assertEqual(result["events_sealed"], 12 * 60)
        self.assertGreater(result["gateway_stats"]["flagged"], 0)

    def test_benchmark_runs(self):
        result = benchmark(500)
        self.assertEqual(result["events"], 500)
        self.assertGreater(result["events_per_second"], 0)


if __name__ == "__main__":
    unittest.main()
