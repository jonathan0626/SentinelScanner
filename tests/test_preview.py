import json
import re
import unittest
from base64 import b64decode

from tools.preview import render_preview


class PreviewTests(unittest.TestCase):
    def test_self_contained_sample(self):
        page = render_preview()
        self.assertNotRegex(page, r'(?:src|href)="/|type="file"|/api/scan')
        data = json.loads(re.search(r'id="sample-data">(.*?)</script>', page)[1])
        export = data["exports"]["json"]["url"].split(",")[1]
        self.assertEqual(json.loads(b64decode(export)), data["report"])
        self.assertEqual(len(data["rules"]), 10)
        self.assertEqual(len(data["report"]["results"]), 24)
        imports = json.loads(re.search(r'type="importmap">(.*?)</script>', page)[1])["imports"]
        self.assertIn("sentinel-app", imports)
        adapter = b64decode(imports["sentinel-api"].split(",")[1])
        self.assertNotIn(b"fetch(", adapter)
        self.assertNotIn(b"FileReader", adapter)
