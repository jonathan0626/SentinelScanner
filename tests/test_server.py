"""Loopback integration tests on an ephemeral port with isolated web fixtures."""

import base64
import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from sentinel import server
from sentinel.rules import REFERENCE_DOCUMENT


def sample(name="note.txt", body=b"sample"):
    return {"name": name, "data": base64.b64encode(body).decode("ascii")}


class DashboardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        root = Path(folder.name)
        (root / "index.html").write_text("local test", encoding="utf-8")
        (root / "app.js").write_text("", encoding="utf-8")
        (root / "draft.js").write_text("private", encoding="utf-8")
        (root / "private.txt").write_text("not served", encoding="utf-8")
        (root / ".hidden.svg").write_text("", encoding="utf-8")
        with patch.object(server, "WEB_ROOT", root):
            cls.http = server.create_server(0)
        worker = threading.Thread(target=cls.http.serve_forever, kwargs={"poll_interval": 0.05})
        worker.start()
        cls.addClassCleanup(cls.http.server_close)
        cls.addClassCleanup(worker.join)
        cls.addClassCleanup(cls.http.shutdown)
        cls.origin = "http://" + cls.http.authority

    def request(self, path, body=None, headers=None, method=None):
        method = method or ("POST" if body is not None else "GET")
        headers = dict(headers or {})
        if body is not None and not isinstance(body, bytes):
            body = json.dumps(body).encode()
            headers.setdefault("Origin", self.origin)
            headers.setdefault("Content-Type", "application/json")
        client = http.client.HTTPConnection(server.HOST, self.http.server_port, timeout=5)
        try:
            client.request(method, path, body=body, headers=headers)
            response = client.getresponse()
            return response.status, response.headers, response.read()
        finally:
            client.close()

    def test_only_loopback_assets_and_restrictive_headers(self):
        self.assertEqual(self.http.server_address[0], "127.0.0.1")
        code, headers, data = self.request("/")
        self.assertEqual((code, data), (200, b"local test"))
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertNotIn("Access-Control-Allow-Origin", headers)
        self.assertEqual(self.request("/app.js?version=1", method="HEAD")[2], b"")
        blocked = ("/draft.js", "/private.txt", "/.hidden.svg", "/web/index.html", "/../index.html", "/foo%2fbar")
        for url in blocked:
            with self.subTest(url=url):
                self.assertEqual(self.request(url)[0], 404)

    def test_cross_origin_requests_are_denied(self):
        for headers in (
            {"Origin": "null"},
            {"Origin": "https://example.invalid"},
            {"Host": "example.invalid"},
            {"Sec-Fetch-Site": "cross-site"},
        ):
            with self.subTest(headers=headers):
                self.assertEqual(self.request("/api/demo", headers=headers)[0], 403)
                self.assertEqual(self.request("/api/scan", {"files": [sample()]}, headers)[0], 403)
        self.assertEqual(self.request("/api/scan", b"{}")[0], 403)

    def test_demo_matches_catalog(self):
        demo = json.loads(self.request("/api/demo")[2])
        rules = json.loads(self.request("/api/rules")[2])["rules"]
        identifiers = {rule["id"] for rule in rules}
        self.assertEqual(demo["summary"]["total"], 24)
        for row in demo["results"]:
            for finding in row["findings"]:
                self.assertIn(finding["rule_id"], identifiers)

    def test_in_memory_data_and_duplicate_names(self):
        data = {"files": [sample("same.txt", b""), sample("same.txt", REFERENCE_DOCUMENT)]}
        code, _, raw = self.request("/api/scan", data)
        self.assertEqual(code, 200)
        self.assertNotIn(REFERENCE_DOCUMENT, raw)
        self.assertNotIn(data["files"][1]["data"].encode(), raw)
        report = json.loads(raw)
        self.assertEqual(report["source"], "files")
        self.assertEqual([r["status"] for r in report["results"]], ["clear", "match"])
        self.assertEqual(self.request("/api/export?format=json", report)[0], 200)

    def test_export_formats_and_validation(self):
        report = json.loads(self.request("/api/demo")[2])
        for fmt, ext in (("html", "html"), ("text", "txt"), ("json", "json")):
            with self.subTest(format=fmt):
                code, headers, data = self.request("/api/export?format=" + fmt, report)
                self.assertEqual(code, 200)
                self.assertIn("attachment", headers["Content-Disposition"])
                self.assertIn("." + ext, headers["Content-Disposition"])
                self.assertIn(report["results"][0]["name"].encode(), data)
        self.assertEqual(self.request("/api/export?format=unknown", report)[0], 400)
        report["summary"]["total"] += 1
        self.assertEqual(self.request("/api/export?format=html", report)[0], 400)

    def test_json_rejections(self):
        self.assertEqual(self.request("/api/scan", {}, {"Content-Type": "text/plain"})[0], 415)
        for raw in (b'{"files":[],"files":[]}', b"[]", b"\xff", b"NaN", b"{"):
            with self.subTest(raw=raw):
                headers = {"Content-Type": "application/json", "Origin": self.origin}
                code, _, body = self.request("/api/scan", raw, headers)
                self.assertEqual(code, 400)
                self.assertEqual(set(json.loads(body)), {"error"})

    def test_export_resolves_duplicate_names_as_separate_results(self):
        label = "設備 & <tag>.txt"
        _, _, raw = self.request("/api/scan", {"files": [sample(label), sample(label)]})
        report = json.loads(raw)
        self.assertEqual(len(report["results"]), 2)
        code, _, body = self.request("/api/export?format=html", report)
        self.assertEqual(code, 200)
        self.assertNotIn(b"<tag>", body)
        self.assertIn("設備 &amp; &lt;tag&gt;".encode(), body)

    def test_busy_scanner_returns_a_retryable_response(self):
        slot = threading.BoundedSemaphore(1)
        with patch.object(self.http, "jobs", slot), slot:
            self.assertEqual(self.request("/api/scan", {"files": [sample()]})[0], 429)
            self.assertEqual(self.request("/api/rules")[0], 200)
        self.assertEqual(self.request("/api/scan", {"files": [sample()]})[0], 200)

    def test_no_filesystem_input_or_malformed_data(self):
        for payload in (
            {"path": "private.txt"}, {"files": []}, {"files": [[]]},
            {"files": [sample("one/two")]}, {"files": [sample("C:\\example")]},
            {"files": [sample("name\n")]}, {"files": [sample("a" * 256)]},
            {"files": [{"name": "sample", "data": "!"}]},
            {"files": [dict(sample(), path="test")]},
        ):
            with self.subTest(payload=payload):
                self.assertEqual(self.request("/api/scan", payload)[0], 400)

    def test_byte_and_count_limits(self):
        self.assertEqual(self.request("/api/scan", {"files": [sample()] * 51})[0], 413)
        with patch.object(server, "MAX_FILE_BYTES", 5), patch.object(server, "MAX_TOTAL_BYTES", 8):
            item = sample(body=b"1234")
            self.assertEqual(self.request("/api/scan", {"files": [item] * 2})[0], 200)
            self.assertEqual(self.request("/api/scan", {"files": [item] * 3})[0], 413)
            # Length five and six both encode to eight base64 bytes.
            self.assertEqual(self.request("/api/scan", {"files": [sample()]})[0], 413)
        with patch.object(server, "MAX_SCAN_BODY", 12):
            status, _, _ = self.request("/api/scan", {"files": [sample()]})
            self.assertEqual(status, 413)
