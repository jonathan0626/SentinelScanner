"""Exercise the actual zipapp in a clean working directory."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from zipfile import ZipFile

from sentinel.server import WEB_ASSETS, _assets
from tools.build import build


class BundleTests(unittest.TestCase):
    def test_dashboard_resources(self):
        assets = _assets()
        self.assertEqual(set(assets), {"/", *("/" + name for name in WEB_ASSETS)})
        for mime, data in assets.values():
            self.assertTrue(mime and data)

    def test_portable_cli_and_html(self):
        with tempfile.TemporaryDirectory() as directory:
            app = Path(directory) / "sentinel.pyz"
            build(app)

            def demo(fmt):
                return subprocess.check_output(
                    [sys.executable, "-I", str(app), "demo", "--format", fmt],
                    cwd=directory, timeout=20, encoding="utf-8",
                )

            self.assertEqual(json.loads(demo("json"))["summary"]["total"], 24)
            self.assertIn("File scan report", demo("html"))
            with ZipFile(app) as archive:
                names = set(archive.namelist())
                self.assertTrue(all(f"sentinel/web/{name}" in names for name in WEB_ASSETS))
                self.assertIn("licenses/Geist-OFL.txt", names)
                self.assertIn("licenses/Lucide-ISC.txt", names)
                self.assertFalse(any("tests/" in path or "__pycache__" in path for path in names))
