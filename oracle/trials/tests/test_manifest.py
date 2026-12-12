"""The S13 comparison cannot pass with tampered or incomplete evidence."""

from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from load_core import Sample, workload_statistics
from manifest import digest, dump, exact_weighted, read_samples, review_dns_readiness, samples, score, verify_fault
from readiness import EXPECTED_FEDERATION, MANAGEMENT_PATH, TARGET, WIRE_CASE


class ManifestChecks(unittest.TestCase):
    def manifest(self, root):
        row = {"lane": "http", "phase": "cold", "engine": "java", "repeat": 0,
               "samples": "sample.jsonl", "resource_samples": "resource.json", "fixture_sha256": {"fixture": "sample"}}
        offered = Sample(order=0, scheduled_ns=100, started_ns=120, ended_ns=130, result="validated")
        row["workload"] = workload_statistics([offered], rate=1, seconds=1, max_in_flight=1)
        row["sha256"] = samples(root / row["samples"], [vars(offered)])
        dump(root / row["resource_samples"], [{"monotonic_ns": 10}, {"monotonic_ns": 20}])
        row["resource_sha256"] = digest((root / row["resource_samples"]).read_bytes())
        return {"schema": 2, "runs": [row, {**row, "engine": "rust"}], "profile": "smoke",
                "diversity": [], "faults": {}, "tls_rotation": [], "federation_recovery": []}

    def test_dns_readiness_acceptance_and_timing_must_match_private_artifact(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            artifact = root / "dns_udp-1" / "java" / "federation-readiness.json"
            artifact.parent.mkdir(parents=True)
            result = {"management_path": MANAGEMENT_PATH, "wire_case": WIRE_CASE,
                      "transport": "udp", "accepted_target": TARGET, "elapsed_ns": 10,
                      "accepted_management": EXPECTED_FEDERATION,
                      "attempts": [{"stage": "management", "elapsed_ns": 2, "result": "pending", "http_status": 200},
                                   {"stage": "management", "elapsed_ns": 3, "result": "accepted", "http_status": 200},
                                   {"stage": "wire", "elapsed_ns": 9, "result": "accepted"}]}
            row = {"lane": "dns_udp", "repeat": 1, "engine": "java", "startup_to_ready_ns": 20,
                   "dns_startup_barrier": {"artifact": str(artifact.relative_to(root)), "elapsed_ns": 10, "attempts": 3}}

            def write(value):
                dump(artifact, value)
                row["dns_startup_barrier"]["sha256"] = digest(artifact.read_bytes())

            write(result)
            review_dns_readiness(root, row)
            row["startup_to_ready_ns"] = 9
            with self.assertRaisesRegex(ValueError, "missing from startup latency"):
                review_dns_readiness(root, row)
            row["startup_to_ready_ns"] = 20
            changed = deepcopy(result)
            changed["accepted_target"] = "foreign.example.test."
            write(changed)
            with self.assertRaisesRegex(ValueError, "different endpoint, mapping, or wire"):
                review_dns_readiness(root, row)
            changed = deepcopy(result)
            changed["attempts"][0]["stage"] = "wire"
            write(changed)
            with self.assertRaisesRegex(ValueError, "precedes accepted management"):
                review_dns_readiness(root, row)
            artifact.write_text("tampered")
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                review_dns_readiness(root, row)

    def test_digest_duplicate_and_fixture_negative_controls(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            manifest = self.manifest(root)
            self.assertEqual(score(root, manifest)["status"], "characterized")
            duplicate = deepcopy(manifest)
            duplicate["runs"].append(duplicate["runs"][0])
            with self.assertRaisesRegex(ValueError, "duplicate trial"):
                score(root, duplicate)
            fixtures = deepcopy(manifest)
            fixtures["runs"][1]["fixture_sha256"] = {"fixture": "drift"}
            with self.assertRaisesRegex(ValueError, "fixture bytes differ"):
                score(root, fixtures)
            evidence = manifest["runs"][0]
            corrupt = vars(Sample(order=1, scheduled_ns=100, started_ns=120, ended_ns=130, result="validated"))
            evidence["sha256"] = samples(root / evidence["samples"], [corrupt])
            with self.assertRaisesRegex(ValueError, "indices"):
                read_samples(root, evidence)
            (root / evidence["samples"]).write_text("tampered")
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                read_samples(root, evidence)

    def test_weighted_per_key_mismatch_same_frequency(self):
        java = [{"key": f"x{i}", "target": f"steering-target-{i % 2 + 1}", "urls": [str(i)]}
                for i in range(1000)]
        self.assertEqual(exact_weighted(java, java)["mismatch"], 0)
        changed = deepcopy(java)
        changed[0]["target"], changed[1]["target"] = changed[1]["target"], changed[0]["target"]
        compare = exact_weighted(java, changed)
        self.assertEqual(compare["java"], compare["rust"])
        self.assertEqual(compare["mismatch"], 2)

    def test_workload_summary_cannot_invent_throughput_or_latency(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            original = self.manifest(root)
            for field, value in (("validated_per_second_including_drain", 999999), ("latency_ns", {"99": 0})):
                mutant = deepcopy(original)
                mutant["runs"][1]["workload"][field] = value
                with self.assertRaisesRegex(ValueError, "workload metrics do not reconcile"):
                    score(root, mutant)

    def test_missing_lanes_and_equal_empty_diversity_cannot_pass(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            manifest = self.manifest(root)
            manifest.update(profile="local-synthetic", lanes=["http"], repeat=3)
            manifest["diversity"] = [{"engine": engine, "repeat": 0, "ordered_urls": []}
                                     for engine in ("java", "rust")]
            report = score(root, manifest)
            self.assertEqual(report["status"], "failed")
            self.assertTrue(any("requires HTTP, HTTPS, UDP DNS, and TCP DNS lanes" in failure
                                for failure in report["checks_failed"]))
            self.assertTrue(any("invalid client-steering diversity" in failure for failure in report["checks_failed"]))

    def test_fault_requires_three_live_views_and_real_snapshot_age(self):
        def aged(observed, config, health):
            return {"observed_ms": observed, "accepted_ms": {"config": config, "health": health},
                    "age_ms": {"config": observed - config, "health": observed - health}}

        fault = {"config_requested_ns": 50, "config_accepted_ns": 60,
                 "health_requested_ns": 80, "health_accepted_ns": 90,
                 "old_view_after_outage": "a-old", "old_view_after_malformed": "a-old",
                 "outage_duration_ns": 10, "failure_attempts": {"health": 1, "steering": 1},
                 "served_snapshot_ages": {
                     "before_outage": aged(100, 50, 60), "during_outage": aged(150, 50, 60),
                     "after_config": aged(180, 161, 60), "after_recovery": aged(210, 161, 200),
                 }}
        raw = [
            {"result": "validated", "started_ns": 11, "ended_ns": 33, "observed": "a-old"},
            {"result": "validated", "started_ns": 65, "ended_ns": 71, "observed": "b-old"},
            {"result": "validated", "started_ns": 95, "ended_ns": 99, "observed": "b-new"},
        ]
        self.assertTrue(verify_fault(fault, raw))
        self.assertFalse(verify_fault(fault, [raw[0], raw[2]]))
        stale = deepcopy(raw)
        stale[2]["observed"] = "b-old"
        self.assertFalse(verify_fault(fault, stale))
        mixed = deepcopy(raw)
        mixed[1]["observed"] = "a-new"
        self.assertFalse(verify_fault(fault, mixed))
        fault["served_snapshot_ages"]["during_outage"]["age_ms"]["health"] = 0
        self.assertFalse(verify_fault(fault, raw))


if __name__ == "__main__":
    unittest.main()
