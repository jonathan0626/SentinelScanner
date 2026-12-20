"""CLI and filesystem boundary. Fixtures contain only inert data."""

import io
import json
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from sentinel import cli, paths
from sentinel.rules import REFERENCE_DOCUMENT


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        status = cli.main([str(arg) for arg in argv])
    return status, out.getvalue(), err.getvalue()


class CommandLineTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()

    def test_demo_is_useful_without_a_server_or_sample_directory(self):
        status, output, error = run("demo", "--format", "json")
        self.assertEqual((status, error), (0, ""))
        report = json.loads(output)
        self.assertEqual(report["source"], "demo")
        self.assertEqual(report["summary"]["total"], 24)
        self.assertEqual(run("demo", "--fail-on", "match")[0], 3)

    def test_recursive_order_same_basenames_and_name_privacy(self):
        for folder in ("z", "a"):
            parent = self.root / folder
            parent.mkdir()
            (parent / "notes.txt").write_bytes(folder.encode())
        (self.root / "m.txt").write_bytes(b"mid")
        code, output, _ = run("scan", self.root, "--format", "json")
        self.assertEqual(code, 0)
        rows = json.loads(output)["results"]
        self.assertEqual([r["name"] for r in rows], ["notes.txt", "m.txt", "notes.txt"])
        self.assertNotEqual(rows[0]["sha256"], rows[2]["sha256"])
        self.assertNotIn(self.root.name, output)

    def test_empty_folder_and_missing_input(self):
        code, _, message = run("scan", self.root)
        self.assertEqual(code, 1)
        self.assertIn("No files", message)
        code, output, _ = run("scan", self.root / "missing.txt", "--format", "json")
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(output)["results"][0]["status"], "skipped")
        self.assertNotIn(self.root.name, output)

    def test_threshold_exits_without_suppressing_output(self):
        file = self.root / "example.png"
        file.write_bytes(b"plain text")
        self.assertEqual(run("scan", file, "--fail-on", "match")[0], 0)
        self.assertEqual(run("scan", file, "--fail-on", "review")[0], 3)
        file.write_bytes(REFERENCE_DOCUMENT)
        status, output, _ = run("scan", file, "--fail-on", "match", "--format", "json")
        self.assertEqual(status, 3)
        self.assertEqual(json.loads(output)["summary"]["match"], 1)
        self.assertEqual(run("scan", file, self.root / "missing", "--fail-on", "match")[0], 1)

    def test_output_is_new_utf8_file_only(self):
        file = self.root / "資料.txt"
        file.write_bytes(b"sample")
        report = self.root / "report.html"
        code, stdout, stderr = run("scan", file, "--format", "html", "-o", report)
        self.assertEqual((code, stdout, stderr), (0, "", ""))
        self.assertIn(file.name, report.read_text("utf-8"))
        self.assertEqual(run("scan", file, "-o", file)[0], 2)
        self.assertEqual(file.read_bytes(), b"sample")

    def test_oversize_skipped_without_opening(self):
        file = self.root / "large.bin"
        with file.open("wb") as stream:
            stream.truncate(paths.MAX_FILE_BYTES + 1)
        with patch.object(paths, "_read", side_effect=AssertionError("unexpected file read")):
            code, report, _ = run("scan", file, "--format", "json")
        self.assertEqual(code, 1)
        self.assertIsNone(json.loads(report)["results"][0]["sha256"])

    def test_scan_limits_fail_before_writing_a_partial_report(self):
        file = self.root / "plain"
        file.write_bytes(b"ab")
        target = self.root / "report.txt"
        for key in ("MAX_TOTAL_BYTES", "MAX_FILES", "MAX_ENTRIES"):
            with self.subTest(key=key), patch.object(paths, key, 1):
                self.assertEqual(run("scan", file, file, "-o", target)[0], 2)
                self.assertFalse(target.exists())

    def test_read_errors_are_redacted(self):
        file = self.root / "plain"
        file.write_bytes(b"ab")
        with patch.object(paths, "_read", side_effect=OSError("private detail")):
            code, output, stderr = run("scan", file)
        self.assertEqual(code, 1)
        self.assertNotIn("private detail", output + stderr)

    def test_changed_file_is_not_classified(self):
        file = self.root / "notes"
        file.write_bytes(b"before")
        old = file.stat()
        file.write_bytes(b"after")
        with self.assertRaises(OSError):
            paths._read(file, old)

    def test_link_or_reparse_directory_is_never_enumerated(self):
        # Also exercise both branches on hosts without symlink privileges.
        links = (
            SimpleNamespace(st_mode=stat.S_IFLNK),
            SimpleNamespace(st_mode=stat.S_IFDIR,
                            st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT),
        )
        for info in links:
            with (
                self.subTest(info=info),
                patch.object(Path, "lstat", return_value=info),
                patch.object(os, "scandir", side_effect=AssertionError("link was enumerated")),
            ):
                report = paths.scan_paths([Path("link")])
                self.assertEqual(report["summary"]["skipped"], 1)

    def test_directory_link_and_explicit_link_parent_skipped(self):
        folder = self.root / "private"
        folder.mkdir()
        (folder / "data.txt").write_bytes(b"ab")
        link = self.root / "other"
        try:
            link.symlink_to(folder, target_is_directory=True)
        except OSError:
            self.skipTest("Creating symlinks is not permitted on this platform")
        for path in (link, link / "data.txt"):
            with self.subTest(path=path):
                code, report, _ = run("scan", path, "--format", "json")
                self.assertEqual(code, 1)
                self.assertEqual(json.loads(report)["summary"]["skipped"], 1)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX pipes only")
    def test_special_files_are_skipped(self):
        path = self.root / "pipe"
        os.mkfifo(path)
        self.assertEqual(run("scan", path)[0], 1)

    def test_cli_rejects_out_of_range_ports(self):
        for port in ("-1", "0", "65536"):
            with self.subTest(port=port), self.assertRaises(SystemExit) as exc:
                run("serve", "--port", port)
            self.assertEqual(exc.exception.code, 2)
