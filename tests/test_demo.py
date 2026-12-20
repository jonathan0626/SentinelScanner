"""Tests for the original fixture corpus and its public report."""

import unittest

from sentinel.demo import demo_files, demo_report
from sentinel.engine import scan_bytes
from sentinel.rules import rule_catalog


class DemoTests(unittest.TestCase):
    def test_demo_uses_real_scanner_and_stable_unique_inputs(self):
        files = list(demo_files())
        self.assertEqual(len({name for name, _ in files}), 24)
        self.assertEqual(len({data for _, data in files}), 24)
        expected = [scan_bytes(name, body) for name, body in files]
        first, second = demo_report(), demo_report()
        self.assertEqual(first["source"], "demo")
        self.assertEqual(first["results"], expected)
        self.assertEqual(second["results"], expected)
        self.assertNotEqual(first["id"], second["id"])

    def test_summary_and_reference_consumers(self):
        report = demo_report()
        self.assertEqual(report["summary"], {
            "total": 24, "match": 4, "review": 3, "clear": 17, "skipped": 0,
            "bytes": sum(len(body) for _, body in demo_files()),
        })
        hits = [hit for row in report["results"] for hit in row["findings"]]
        self.assertEqual(len(hits), 8)
        catalog = {rule["id"]: rule for rule in rule_catalog()}
        self.assertEqual({h["method"] for h in hits}, {"hash", "bytes", "text", "heuristic"})
        for hit in hits:
            rule = catalog[hit["rule_id"]]
            for key in ("title", "severity", "method"):
                self.assertEqual(rule[key], hit[key])
        self.assertEqual(
            {h["rule_id"] for h in hits if h["method"] != "heuristic"},
            {key for key, rule in catalog.items() if rule["synthetic"]},
        )
