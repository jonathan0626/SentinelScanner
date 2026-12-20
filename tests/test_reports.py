"""Contract and output-safety tests for the three portable report formats."""

import json
import unittest
from copy import deepcopy
from html.parser import HTMLParser

from sentinel.demo import demo_report
from sentinel.engine import make_report, scan_bytes, skipped
from sentinel.reports import render_report
from sentinel.rules import ATLAS_MARKER


class MarkupAudit(HTMLParser):
    """Record active or externally loaded content without running a browser."""

    def __init__(self):
        super().__init__()
        self.resources = []

    def handle_starttag(self, tag, attrs):
        if tag in {"script", "iframe", "object", "form", "embed", "link", "img", "image"}:
            self.resources.append(tag)
        self.resources.extend(
            key for key, _ in attrs if key.startswith("on") or key in {"href", "src", "srcset"}
        )


def mixed():
    return make_report([
        scan_bytes("sample.bin", ATLAS_MARKER),
        scan_bytes("sample.bin", b"ordinary"),
        scan_bytes("picture.png", b"text"),
        skipped("unavailable.txt", 123, "Read failed."),
    ], "files")


class RenderingTests(unittest.TestCase):
    def test_demo_preserves_every_finding_and_digest(self):
        report = demo_report()
        original = deepcopy(report)
        exported = render_report(report, "json")
        self.assertEqual(json.loads(exported), report)
        self.assertEqual(render_report(json.loads(exported), "json"), exported)
        for fmt in ("text", "html"):
            body = render_report(report, fmt)
            self.assertIn("Sample scan", body)
            self.assertIn("educational rules", body)
            self.assertIn(report["id"], body)
            for row in report["results"]:
                self.assertIn(row["sha256"], body)
                for finding in row["findings"]:
                    self.assertIn(finding["rule_id"], body)
        self.assertEqual(report, original)

    def test_mixed_results_keep_duplicate_names_and_offset_zero(self):
        report = mixed()
        for fmt in ("html", "text"):
            body = render_report(report, fmt)
            for expected in ("Matched", "Clear", "Review", "Skipped", "Read failed.", "Byte offset 0"):
                self.assertIn(expected, body)
            self.assertGreaterEqual(body.count("sample.bin"), 2)
            self.assertIn(f"{report['summary']['bytes']:,} input bytes", body)

    def test_empty_scan_and_empty_file(self):
        empty = make_report([], "cli")
        for fmt in ("html", "text"):
            self.assertIn("No files in this scan", render_report(empty, fmt))
        blank = make_report([scan_bytes("empty.pdf", b"")], "files")
        self.assertEqual(json.loads(render_report(blank, "json")), blank)
        self.assertIn("Review", render_report(blank, "text"))

    def test_html_is_inert_and_standalone(self):
        report = mixed()
        report["results"][0]["name"] = '研究<img src=x onerror="alert(1)">&.txt'
        report["results"][0]["findings"][0]["title"] = "<svg onload=run()>"
        report["results"][3]["reason"] = "<script>unexpected"
        body = render_report(report, "html")
        parser = MarkupAudit()
        parser.feed(body)
        self.assertEqual(parser.resources, [])
        self.assertIn("default-src 'none'", body)
        self.assertIn("研究&lt;img", body)
        self.assertIn("&amp;.txt", body)
        self.assertIn("&lt;svg onload", body)
        self.assertIn("&lt;script&gt;unexpected", body)
        self.assertIn("@media print", body)

    def test_controls_cannot_forge_lines_or_change_text_direction(self):
        report = mixed()
        report["results"][1]["name"] = "name\n\x1b[31m\u202e\u0085\u2028.csv"
        for fmt in ("html", "text", "json"):
            body = render_report(report, fmt)
            for character in ("name\n", "\x1b", "\u202e", "\u0085", "\u2028"):
                self.assertNotIn(character, body)

    def test_private_paths_and_input_bytes_never_reach_exports(self):
        rows = [
            scan_bytes(r"C:\private\desk\notes.md", b"Never serialize raw data."),
            skipped("/private/desk/disappeared", 0, "Read failed."),
        ]
        for fmt in ("html", "text", "json"):
            body = render_report(make_report(rows, "cli"), fmt)
            self.assertNotIn("private", body)
            self.assertNotIn("Never serialize raw data.", body)
            self.assertIn("notes.md", body)

    def test_all_formats_reject_inconsistent_and_unexpected_fields(self):
        for field, value in (("bytes", 123456), ("clear", True), ("unexpected", "x")):
            report = mixed()
            report["summary"][field] = value
            for fmt in ("text", "html", "json"):
                with self.subTest(field=field, fmt=fmt), self.assertRaises(ValueError):
                    render_report(report, fmt)
        with self.assertRaises(ValueError):
            render_report(mixed(), "xml")

    def test_untrusted_json_never_becomes_markup_or_file_content(self):
        for key, value in (
            ("schema_version", True),
            ("id", "<script>"),
            ("created_at", "2024-02-30T12:30:31Z"),
            ("source", ["demo"]),
            ("results", []),
            ("results", [None]),
            ("summary", None),
            ("secret", "internal"),
        ):
            report = mixed()
            report[key] = value
            with self.subTest(field=key), self.assertRaises(ValueError):
                render_report(report, "html")
        with self.assertRaises(ValueError):
            render_report(None, "html")

    def test_result_and_finding_validation(self):
        for key, value in (
            ("name", "../private.csv"),
            ("name", r"D:\private.csv"),
            ("name", "x" * 256),
            ("name", "\ud800"),
            ("kind", None),
            ("sha256", "0" * 63),
            ("status", "clear"),
            ("size", True),
            ("reason", "unexpected"),
            ("data", "secret"),
            ("findings", []),
            ("findings", {}),
            ("findings", [None]),
        ):
            report = mixed()
            report["results"][0][key] = value
            with self.subTest(field=key), self.assertRaises(ValueError):
                render_report(report, "text")
        for key, value in (
            ("severity", ["high"]),
            ("method", "heuristic"),
            ("offset", -1),
            ("offset", len(ATLAS_MARKER)),
            ("title", {}),
            ("detail", "Found in /home/private/file.txt"),
            ("rule_id", "<style>"),
            ("sample", "secret"),
        ):
            report = mixed()
            report["results"][0]["findings"][0][key] = value
            with self.subTest(field=key), self.assertRaises(ValueError):
                render_report(report, "json")

    def test_skip_reason_must_be_public_and_digest_absent(self):
        for key, value in (("reason", r"Error in D:\private.txt"), ("sha256", "0" * 64)):
            report = mixed()
            report["results"][-1][key] = value
            with self.subTest(field=key), self.assertRaises(ValueError):
                render_report(report, "html")

    def test_row_limit_and_maximum_basename(self):
        item = scan_bytes("a" * 255, b"")
        report = make_report([item] * 512, "cli")
        self.assertEqual(len(json.loads(render_report(report, "json"))["results"]), 512)
        with self.assertRaises(ValueError):
            render_report(make_report([item] * 513, "cli"), "json")
