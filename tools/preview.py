"""Build a self-contained sample walkthrough for offline use or static hosting."""

from __future__ import annotations

import argparse
from base64 import b64encode
import json
from pathlib import Path
import re

from sentinel.demo import demo_report
from sentinel.reports import render_report
from sentinel.rules import rule_catalog
from sentinel.server import FORMATS, WEB_ASSETS
from tools.build import NOTICES

ROOT = Path(__file__).resolve().parents[1]
WEB = ROOT / "sentinel" / "web"


def _uri(mime: str, content: bytes) -> str:
    return f"data:{mime};base64,{b64encode(content).decode('ascii')}"


def _modules() -> dict[str, str]:
    # Bare specifiers let the browser resolve imports from an in-memory map
    # even when the page has been opened directly from the filesystem.
    modules = {}
    for name in ("api", "icons", "model", "views", "app"):
        src = ROOT / "tools" / "preview-api.js" if name == "api" else WEB / f"{name}.js"
        code = src.read_text(encoding="utf-8")
        code = re.sub(r'from "\./([a-z]+)\.js"', r'from "sentinel-\1"', code)
        modules["sentinel-" + name] = _uri("text/javascript", code.encode())
    return modules


def render_preview() -> str:
    report = demo_report()
    payload = {"report": report, "rules": rule_catalog(), "exports": {}}
    for fmt, (mime, extension) in FORMATS.items():
        payload["exports"][fmt] = {
            "extension": extension,
            "url": _uri(mime, render_report(report, fmt).encode()),
        }

    html = (WEB / "index.html").read_text(encoding="utf-8")
    html = re.sub(r'(?m)^  <(?:link rel="(?:stylesheet|preload)"|script) .*\n', "", html)
    html = html.replace("Sentinel · File scanner", "Sentinel · Sample explorer")
    html = html.replace('>Scanner</a>', '>Results</a>')
    html = html.replace('data-view="history"', 'data-view="history" hidden')
    html = html.replace('data-action="privacy" aria-label="Local only. How files are processed"',
                        'data-action="help" aria-label="Read-only demo. How to read results"')
    html = html.replace('>Local only</button>', '>Read-only</button>')
    html = re.sub(r'<noscript>.*?</noscript>',
                  '<noscript>Enable JavaScript to explore the sample report.</noscript>', html)
    # Replace the whole input area before publishing, including the drag target
    # hint and both file pickers. A failed script load must not suggest uploads.
    sample = f"""<div class="hero-content">
          <h1 id="scanner-title">Sample explorer</h1>
          <p>{report['summary']['total']} synthetic files. No uploads or live scans.</p>
          <div class="actions">
            <button class="primary" id="example"><i data-i="ScanSearch"></i>View evidence</button>
            <button class="glass" id="library"><i data-i="BookOpen"></i>Rule library</button>
          </div>
        </div>
      </div>
      """
    html, count = re.subn(r'<div class="hero-content">.*?(?=<div id="job")', sample, html, flags=re.S)
    if count != 1 or 'type="file"' in html:
        raise ValueError("Could not isolate the sample report from the file controls.")
    for name in ("mark.svg", "field.svg", "stack.webp"):
        html = html.replace(f'"/{name}"', f'"{_uri(WEB_ASSETS[name], (WEB / name).read_bytes())}"')
    css = "\n".join((WEB / name).read_text(encoding="utf-8")
                    for name in ("styles.css", "responsive.css"))
    css = css.replace("/geist.ttf", _uri("font/ttf", (WEB / "geist.ttf").read_bytes()))
    css += """
    @media (max-width: 600px) {
      nav {justify-content: flex-start; gap: 30px}
      .hero .actions {grid-template-columns: 1fr 1fr}
    }
    """
    notices = "\n\n".join((ROOT / "licenses" / name).read_text(encoding="utf-8")
                           for name in NOTICES)
    theme = (WEB / "theme.js").read_text(encoding="utf-8")
    data = json.dumps(payload, separators=(",", ":")).replace("<", r"\u003c")
    imports = json.dumps({"imports": _modules()})
    head = f"""
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; connect-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline' data:; img-src data:; font-src data:; base-uri 'none'; form-action 'none'">
  <style>{css}</style>
  <script type="text/plain" id="third-party-notices">{notices}</script>
  <script>{theme}</script>
  <script type="application/json" id="sample-data">{data}</script>
  <script type="importmap">{imports}</script>
  <script type="module">import "sentinel-app"</script>
</head>"""
    return html.replace("</head>", head)


def build_preview(dist: Path, *, site: bool = False) -> Path:
    """Keep deployable files separate from local downloads and build artifacts."""
    target = dist / "site" / "index.html" if site else dist / "preview.html"
    folder = target.parent
    folder.mkdir(parents=True, exist_ok=True)
    if site and (folder.is_symlink() or target.is_symlink() or
                 any(entry != target for entry in folder.iterdir())):
        raise ValueError("Expected an isolated site directory containing only index.html.")
    target.write_text(render_preview(), encoding="utf-8", newline="\n")
    return target


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--site", action="store_true", help="Write dist/site/index.html for static hosting.")
    args = parser.parse_args()
    path = build_preview(ROOT / "dist", site=args.site)
    print(f"Built {path.relative_to(ROOT).as_posix()}")
