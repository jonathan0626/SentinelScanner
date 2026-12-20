"""Behavioral checks for the pure engine. No network, disk or external samples."""

from datetime import datetime, timezone
from hashlib import sha256
import json
import unittest

from sentinel.engine import MAX_FILE_BYTES, make_report, scan_bytes, skipped
from sentinel.rules import (
    AMBER_LABEL,
    ATLAS_MARKER,
    INDIGO_LABEL,
    PRISM_MARKER,
    REFERENCE_DOCUMENT,
    rule_catalog,
)


class EngineTests(unittest.TestCase):
    def test_exact_digest_requires_the_whole_document(self):
        data = REFERENCE_DOCUMENT
        result = scan_bytes("other-name.txt", data)
        self.assertEqual(result["sha256"], sha256(data).hexdigest())
        self.assertEqual(result["status"], "match")
        self.assertEqual(result["findings"][0]["rule_id"], "HASH-001")
        self.assertIsNone(result["findings"][0]["offset"])
        for changed in (data[:-1], data + b" ", data.upper()):
            self.assertEqual(scan_bytes("proof.txt", changed)["status"], "clear")

    def test_marker_locations_are_first_byte_offsets_not_character_counts(self):
        prefix = "雲朵 ".encode()
        data = prefix + INDIGO_LABEL.upper() + b" " + INDIGO_LABEL
        result = scan_bytes("cloud.txt", data)
        self.assertEqual(len(result["findings"]), 1)
        hit = result["findings"][0]
        self.assertEqual(hit["offset"], len(prefix))
        self.assertEqual(hit["method"], "text")

    def test_binary_checks_are_exact_and_count_each_rule_once(self):
        data = ATLAS_MARKER * 3 + PRISM_MARKER
        result = scan_bytes("studio.bin", data)
        self.assertEqual(
            [(f["rule_id"], f["offset"]) for f in result["findings"]],
            [("BYTE-001", 0), ("BYTE-002", 3 * len(ATLAS_MARKER))],
        )
        self.assertEqual(scan_bytes("studio.bin", ATLAS_MARKER.lower())["status"], "clear")

    def test_heuristics_are_review_only_and_preserve_no_content(self):
        cases = (
            ("brief.PDF.Txt", b"studio", "HEUR-001", None),
            ("notes.docx.bin", b"studio", "HEUR-001", None),
            ("blue\u202eridge.txt", b"studio", "HEUR-002", None),
            ("note\u2068.txt", b"studio", "HEUR-002", None),
            ("waterfall.JPEG", b"studio", "HEUR-003", 0),
            ("empty.zip", b"", "HEUR-003", None),
            ("table.csv", b"studio\x00", "HEUR-004", 6),
            ("note. ", b"studio", "HEUR-005", None),
        )
        for name, data, rule_id, offset in cases:
            with self.subTest(rule_id=rule_id, name=name):
                row = scan_bytes(name, data)
                self.assertEqual(row["status"], "review")
                self.assertEqual(len(row["findings"]), 1)
                finding = row["findings"][0]
                self.assertEqual(finding["rule_id"], rule_id)
                self.assertEqual(finding["offset"], offset)
                self.assertNotIn("studio", json.dumps(row))

    def test_mixed_evidence_keeps_all_findings_without_downgrading_match(self):
        row = scan_bytes("proof.pdf.txt", AMBER_LABEL + b"\x00")
        self.assertEqual(row["status"], "match")
        self.assertEqual(
            [f["rule_id"] for f in row["findings"]],
            ["TEXT-001", "HEUR-001", "HEUR-004"],
        )

    def test_zero_and_wide_text_do_not_trigger_nul_rule(self):
        for data in (b"", "灰".encode("utf-16"), "灰".encode("utf-32")):
            row = scan_bytes("draft.txt", data)
            self.assertEqual(row["status"], "clear")
            self.assertEqual(row["kind"], "Text" if data else "Empty")

    def test_file_kind_is_only_a_hint(self):
        for name, body, kind in (
            ("cover.png", b"\x89PNG\r\n\x1a\n", "PNG"),
            ("image.JpG", b"\xff\xd8\xff", "JPEG"),
            ("sample.gif", b"GIF89a", "GIF"),
            ("book.pdf", b"%PDF-", "PDF"),
            ("bundle.zip", b"PK\x03\x04", "ZIP"),
            ("bundle.zip", b"PK\x05\x06", "ZIP"),
            ("draft.json", b"not parsed", "JSON"),
            ("model.1.0.txt", b"version", "Text"),
            ("v1.2", b"\xfd", "Binary"),
            ("note", b"a" * 4095 + "雲".encode(), "Text"),
        ):
            with self.subTest(name=name, kind=kind):
                row = scan_bytes(name, body)
                self.assertEqual(row["kind"], kind)
                self.assertEqual(row["status"], "clear")

    def test_input_boundary_includes_last_byte_and_skips_oversize(self):
        self.assertEqual(MAX_FILE_BYTES, 8 * 1024 * 1024)
        size = MAX_FILE_BYTES - len(PRISM_MARKER)
        data = b"a" * size + PRISM_MARKER
        exact = scan_bytes("atlas.bin", data)
        self.assertEqual(exact["findings"][0]["offset"], size)
        over = scan_bytes("atlas.bin", data + b" ")
        self.assertEqual(over["status"], "skipped")
        self.assertIsNone(over["sha256"])
        self.assertEqual(over["findings"], [])
        self.assertEqual(over["size"], MAX_FILE_BYTES + 1)

    def test_limits_private_names_and_control_characters(self):
        for raw in ("/private/item.txt", "C:\\private\\item.txt", "C:item.txt", "C:D:item.txt"):
            self.assertEqual(scan_bytes(raw, b"x")["name"], "item.txt")
        for raw in ("", ".", "..", "  ", "/"):
            self.assertEqual(scan_bytes(raw, b"x")["name"], "unnamed")
        row = scan_bytes("notes/\u202e\n\udc80\r\0.txt", b"x")
        self.assertTrue(row["name"].isprintable())
        self.assertTrue(row["name"].endswith(".txt"))
        self.assertEqual(row["status"], "review")
        long_name = scan_bytes("a" * 500 + ".txt", b"x")["name"]
        self.assertEqual(len(long_name), 255)
        self.assertTrue(long_name.endswith(".txt"))

    def test_skips_do_not_return_paths_or_raw_exceptions(self):
        row = skipped("/private/name.txt", 5, "Cannot open /private/name.txt")
        self.assertNotIn("private", json.dumps(row))
        self.assertEqual(row["name"], "name.txt")
        self.assertIsNone(row["sha256"])
        self.assertEqual(row["kind"], "Unknown")
        with self.assertRaises(ValueError):
            skipped("bad.size", -1, "Not readable.")

    def test_catalog_is_detached_from_scan_rules(self):
        rules = rule_catalog()
        self.assertEqual(len(rules), 10)
        self.assertEqual(len({r["id"] for r in rules}), len(rules))
        for rule in rules:
            self.assertEqual(rule["synthetic"], rule["method"] != "heuristic")
        rules[0]["title"] = "modified outside"
        self.assertNotEqual(rule_catalog()[0]["title"], "modified outside")

    def test_report_consumes_an_iterator_once_and_counts_each_file_once(self):
        rows = [
            scan_bytes("proof.txt", AMBER_LABEL + INDIGO_LABEL),
            scan_bytes("proof.txt", b"other"),
            scan_bytes("note. ", b"test"),
            skipped("unavailable.dat", 32, "Unreadable."),
        ]
        report = make_report(iter(rows), "cli")
        self.assertEqual(
            report["summary"],
            dict(total=4, match=1, review=1, clear=1, skipped=1, bytes=sum(r["size"] for r in rows)),
        )
        self.assertEqual(report["results"], rows)
        self.assertEqual(json.loads(json.dumps(report)), report)
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["source"], "cli")
        self.assertRegex(report["id"], r"^[a-f0-9]{12}$")
        self.assertTrue(report["created_at"].endswith("Z"))
        self.assertEqual(datetime.fromisoformat(report["created_at"]).tzinfo, timezone.utc)

    def test_empty_report_and_unknown_source(self):
        report = make_report([], "files")
        self.assertFalse(any(report["summary"].values()))
        with self.assertRaises(ValueError):
            make_report([], "invalid")  # type: ignore[arg-type]
