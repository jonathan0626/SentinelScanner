import json
import re
import unittest
from base64 import b64decode
from pathlib import Path
from tempfile import TemporaryDirectory

from sentinel.reports import render_report
from tools.preview import build_preview, render_preview


class PreviewTests(unittest.TestCase):
    def test_self_contained_sample(self):
        page = render_preview()
        self.assertNotRegex(page, r'(?:src|href)="(?!#|data:)|type="file"|/api/scan')
        self.assertNotRegex(page, r'data-action="(?:files|folder|demo)"|Drop files|Scan files locally')
        self.assertIn("connect-src 'none'", page)
        self.assertIn("form-action 'none'", page)
        self.assertIn("24 synthetic files. No uploads or live scans.", page)
        data = json.loads(re.search(r'id="sample-data">(.*?)</script>', page)[1])
        self.assertEqual(data["report"]["source"], "demo")
        self.assertEqual(set(data["exports"]), {"json", "html", "text"})
        for fmt, export in data["exports"].items():
            with self.subTest(fmt=fmt):
                uri = export["url"]
                self.assertTrue(uri.startswith("data:"))
                self.assertEqual(b64decode(uri.split(",")[1]).decode(), render_report(data["report"], fmt))
        self.assertEqual(len(data["rules"]), 10)
        self.assertEqual(len(data["report"]["results"]), 24)
        imports = json.loads(re.search(r'type="importmap">(.*?)</script>', page)[1])["imports"]
        self.assertIn("sentinel-app", imports)
        self.assertIn("sentinel-api", imports)
        for name, uri in imports.items():
            with self.subTest(module=name):
                self.assertTrue(uri.startswith("data:text/javascript;base64,"))
                code = b64decode(uri.split(",")[1])
                self.assertNotRegex(code, rb"fetch\(|FileReader|XMLHttpRequest|sendBeacon|/api/scan")

    def test_site_build_is_isolated_and_repeatable(self):
        with TemporaryDirectory() as tmp:
            dist = Path(tmp)
            (dist / "sentinel.pyz").write_bytes(b"unrelated artifact")
            self.assertEqual(build_preview(dist), dist / "preview.html")
            for _ in range(2):
                page = build_preview(dist, site=True)
                self.assertEqual(page, dist / "site" / "index.html")
                self.assertEqual(list(page.parent.iterdir()), [page])
                self.assertIn('id="sample-data"', page.read_text(encoding="utf-8"))

    def test_refuse_to_publish_unrelated_files(self):
        with TemporaryDirectory() as tmp:
            dist = Path(tmp)
            folder = dist / "site"
            folder.mkdir()
            extra = folder / "report.json"
            extra.write_bytes(b"unrelated data")
            with self.assertRaisesRegex(ValueError, "isolated site"):
                build_preview(dist, site=True)
            self.assertEqual(list(folder.iterdir()), [extra])
