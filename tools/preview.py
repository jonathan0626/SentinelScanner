"""Create an offline HTML walkthrough with real sample results and no HTTP client."""

from __future__ import annotations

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
    # Retain a single copy of each resource and exclude both file inputs.
    html = re.sub(r'(?m)^  <(?:link|script) .*\n|^      <input .*type="file".*\n', "", html)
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
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline' data:; img-src data:; font-src data:; base-uri 'none'; form-action 'none'">
  <style>{css}</style>
  <script type="text/plain" id="third-party-notices">{notices}</script>
  <script>{theme}</script>
  <script type="application/json" id="sample-data">{data}</script>
  <script type="importmap">{imports}</script>
  <script type="module">import "sentinel-app"</script>
</head>"""
    return html.replace("</head>", head)


if __name__ == "__main__":
    folder = ROOT / "dist"
    folder.mkdir(exist_ok=True)
    (folder / "preview.html").write_text(render_preview(), encoding="utf-8")
    print("Built dist/preview.html")
