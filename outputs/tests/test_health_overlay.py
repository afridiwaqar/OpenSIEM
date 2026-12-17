import json
import os
import tempfile
import unittest
import sys
from pathlib import Path

overlay = Path(__file__).resolve().parents[1] / "overlay"
sys.path.insert(0, str(overlay / "watcher"))
sys.path.insert(1, str(overlay))
import health_agent
from health_agent import HealthAgent
from health_engine import advance_state, classify_sample


class HealthOverlayTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        config = root / "agent.json"
        config.write_text(json.dumps({"host_name": "test-host"}), encoding="utf-8")
        os.chmod(config, 0o600)
        self.agent = HealthAgent(
            config_path=str(config),
            cache_path=str(root / "cache.json"),
            queue_path=str(root / "queue.sqlite"),
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_synthetic_fleet_keeps_unreported_entities_out_of_healthy(self):
        fleet = {
            index: {"expected": True, "applicable": True, "state": "unknown"}
            for index in range(100)
        }
        for index in range(96):
            fleet[index]["state"] = classify_sample("state", "state", None, None, value_text="up")

        vanished = fleet[97]
        vanished["expected"] = False

        flapping = fleet[98]
        state = "healthy"
        candidate_state = None
        candidate_n = recovery_n = 0
        for value in ("down", "up", "down", "up", "down", "down", "down"):
            candidate = classify_sample("state", "state", None, None, value_text=value)
            state, candidate_state, candidate_n, recovery_n, _ = advance_state(
                state, candidate, candidate_state, candidate_n, recovery_n
            )
        self.assertEqual(state, "down")
        for _ in range(4):
            candidate = classify_sample("state", "state", None, None, value_text="up")
            state, candidate_state, candidate_n, recovery_n, _ = advance_state(
                state, candidate, candidate_state, candidate_n, recovery_n
            )
            self.assertEqual(state, "down")
        candidate = classify_sample("state", "state", None, None, value_text="up")
        state, candidate_state, candidate_n, recovery_n, _ = advance_state(
            state, candidate, candidate_state, candidate_n, recovery_n
        )
        flapping["state"] = state

        expected = [entity for entity in fleet.values() if entity["expected"]]
        counts = {}
        for entity in expected:
            counts[entity["state"]] = counts.get(entity["state"], 0) + 1

        self.assertEqual(len(fleet), 100)
        self.assertEqual(counts["healthy"], 97)
        self.assertEqual(counts["unknown"], 2)
        self.assertNotEqual(fleet[96]["state"], "healthy")
        self.assertNotEqual(fleet[99]["state"], "healthy")
        self.assertNotIn(vanished, expected)

    def test_not_applicable_state_is_preserved(self):
        self.assertEqual(
            classify_sample("state", "state", None, None, value_text="not_applicable"),
            "not_applicable",
        )
        self.assertEqual(
            advance_state("healthy", "not_applicable"),
            ("not_applicable", None, 0, 0, True),
        )

    def test_removed_services_are_queued_for_retirement(self):
        self.agent._collector_config = {
            "config_version": "test",
            "collectors": {"services": {"enabled": True, "interval_seconds": 300,
                                        "max_items": 64, "sources": [], "expected": []}},
        }
        self.agent._linux_services = lambda _limit: ({"old-service": "up"}, True)
        first = self.agent._run_collectors()
        self.agent._enqueue(*first)

        self.agent._last_run["services"] = 0
        self.agent._linux_services = lambda _limit: ({}, True)
        second = self.agent._run_collectors()
        self.assertEqual(second[2], [{"kind": "service", "name": "test-host:old-service",
                                      "host": "test-host"}])
        self.agent._enqueue(*second)
        with self.agent._db() as db:
            remaining = db.execute("SELECT count(*) FROM entity_inventory").fetchone()[0]
        self.assertEqual(remaining, 0)

    def test_log_offsets_commit_only_with_queued_batch(self):
        path = Path(self.temp.name) / "auth.log"
        path.write_text("Failed password for demo from 192.0.2.1\n", encoding="utf-8")
        original_sources = health_agent.LOCAL_LOG_SOURCES
        health_agent.LOCAL_LOG_SOURCES = {"auth": (str(path),)}
        try:
            counts, (log_path, offset) = self.agent._count_linux_security_log("auth")
        finally:
            health_agent.LOCAL_LOG_SOURCES = original_sources
        self.assertEqual(counts["authentication_failed"], 1)
        with self.agent._db() as db:
            self.assertIsNone(db.execute("SELECT offset FROM file_offset WHERE path=?", (log_path,)).fetchone())
        self.agent._enqueue([], {}, [], {}, {log_path: offset}, {})
        with self.agent._db() as db:
            stored = db.execute("SELECT offset FROM file_offset WHERE path=?", (log_path,)).fetchone()
        self.assertEqual(stored[0], offset)


if __name__ == "__main__":
    unittest.main()
