"""Portable, self-contained exports of a Sentinel scan.

The CLI creates trusted reports. The browser can POST a modified report to
the same exporter. Validate its schema and internal consistency before *any*
rendering, including JSON. This cannot attest that a scan actually ran.
"""

from __future__ import annotations

import json
import re
from collections.abc import Collection
from datetime import datetime
from html import escape
from importlib.resources import files
from typing import TypeGuard
from unicodedata import category

_STATUSES = {"match": "Matched", "review": "Review", "clear": "Clear", "skipped": "Skipped"}
_SOURCES = {"demo": "Sample scan", "files": "Selected files", "cli": "Command line"}
_METHODS = {"hash": "SHA-256", "bytes": "Byte pattern", "text": "Text marker", "heuristic": "Heuristic"}
_SCOPE = (
    "Sentinel uses educational rules. Review findings manually. "
    "A match alone cannot confirm infection, and clear files may still contain threats."
)

_REPORT_FIELDS = {"schema_version", "id", "created_at", "source", "summary", "results"}
_SUMMARY_FIELDS = {"total", *_STATUSES, "bytes"}
_RESULT_FIELDS = {"name", "size", "sha256", "kind", "status", "findings"}
_FINDING_FIELDS = {"rule_id", "title", "method", "severity", "detail", "offset"}
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z")


def _require(condition: object, field: str) -> None:
    if not condition:
        raise ValueError(f"Invalid report field ({field}).")


def _number(value: object) -> bool:
    # bool is an int subclass. Reject it even where True == 1 would otherwise pass.
    return type(value) is int and 0 <= value <= 2**53 - 1


def _string(value: object, cap: int) -> TypeGuard[str]:
    return (type(value) is str and 0 < len(value) <= cap
            and not any(category(ch) == "Cs" for ch in value))


def _metadata(value: object, cap: int) -> bool:
    # The engine supplies fixed labels and explanations, never paths or excerpts.
    return _string(value, cap) and "/" not in value and "\\" not in value


def _choice(value: object, choices: Collection[str]) -> bool:
    return type(value) is str and value in choices


def _validate_finding(hit: dict, size: int) -> None:
    _require(type(hit) is dict and hit.keys() == _FINDING_FIELDS, "finding")
    _require(_string(hit["rule_id"], 64) and _IDENTIFIER.fullmatch(hit["rule_id"]), "rule_id")
    _require(_choice(hit["method"], _METHODS), "method")
    _require(_choice(hit["severity"], ("high", "medium", "low")), "severity")
    _require(_metadata(hit["title"], 160), "title")
    _require(_metadata(hit["detail"], 512), "detail")
    offset = hit["offset"]
    _require(offset is None or (_number(offset) and offset < size), "offset")


def _validate_result(row: dict) -> None:
    _require(type(row) is dict and _choice(row.get("status"), _STATUSES), "status")
    status = row["status"]
    fields = _RESULT_FIELDS | {"reason"} if status == "skipped" else _RESULT_FIELDS
    _require(row.keys() == fields, "result")
    name = row["name"]
    _require(_string(name, 255) and name not in (".", "..") and "/" not in name
             and "\\" not in name and not re.match("[A-Za-z]:", name), "name")
    _require(_number(row["size"]), "size")
    _require(_metadata(row["kind"], 64), "kind")
    findings = row["findings"]
    _require(type(findings) is list and len(findings) <= 32, "findings")
    if status == "skipped":
        _require(not findings and row["sha256"] is None and _metadata(row["reason"], 256), "skipped")
        return
    digest = row["sha256"]
    _require(_string(digest, 64) and re.fullmatch("[0-9a-f]{64}", digest), "sha256")
    for hit in findings:
        _validate_finding(hit, row["size"])
    expected = "clear"
    if findings:
        direct = any(hit["method"] != "heuristic" for hit in findings)
        expected = "match" if direct else "review"
    _require(status == expected, "status")


def _validate(report: dict) -> None:
    _require(type(report) is dict and report.keys() == _REPORT_FIELDS, "report")
    _require(_number(report["schema_version"]) and report["schema_version"] == 1, "schema_version")
    _require(_string(report["id"], 64) and _IDENTIFIER.fullmatch(report["id"]), "id")
    _require(_choice(report["source"], _SOURCES), "source")
    stamp = report["created_at"]
    _require(_string(stamp, 32) and _TIMESTAMP.fullmatch(stamp), "created_at")
    try:
        datetime.fromisoformat(stamp)
    except ValueError:
        raise ValueError("Invalid report field (created_at).") from None
    rows = report["results"]
    _require(type(rows) is list and len(rows) <= 512, "results")
    expected = dict.fromkeys(_SUMMARY_FIELDS, 0)
    expected["total"] = len(rows)
    for row in rows:
        _validate_result(row)
        expected[row["status"]] += 1
        expected["bytes"] += row["size"]
    summary = report["summary"]
    _require(type(summary) is dict and summary.keys() == _SUMMARY_FIELDS
             and all(_number(n) for n in summary.values()) and summary == expected, "summary")


def _visible(text: str) -> str:
    """Keep filenames on one line and make terminal and bidi controls visible."""
    return "".join(
        f"\\u{ord(c):04x}" if category(c) in ("Cc", "Cf", "Zl", "Zp") else c
        for c in text
    )


def _safe(text: str) -> str:
    return escape(_visible(text))


def _stamp(report: dict) -> str:
    return report["created_at"][:19].replace("T", " ") + " UTC"


def _evidence(hit: dict) -> str:
    parts = [hit["rule_id"], _METHODS[hit["method"]], hit["severity"].capitalize() + " priority"]
    if hit["offset"] is not None:
        parts.append(f"Byte offset {hit['offset']:,}")
    return "  ·  ".join(parts)


def _text(report: dict) -> str:
    summary = report["summary"]
    lines = [
        "SENTINEL  /  FILE SCAN REPORT",
        f"{_SOURCES[report['source']]}  ·  {_stamp(report)}  ·  {report['id']}",
        f"{summary['total']} files  ·  {summary['bytes']:,} input bytes (including skipped files)",
        "  |  ".join(f"{label} {summary[key]}" for key, label in _STATUSES.items()),
        "", _SCOPE,
    ]
    if not report["results"]:
        lines.extend(["", "No files in this scan."])
    for i, row in enumerate(report["results"], 1):
        lines.extend([
            "", f"{i:03d}  [{_STATUSES[row['status']]}]  {_visible(row['name'])}",
            f"     {_visible(row['kind'])}  ·  {row['size']:,} bytes",
        ])
        if row["status"] == "skipped":
            lines.append(f"     Reason  {_visible(row['reason'])}")
        else:
            lines.append(f"     SHA-256  {row['sha256']}")
        for hit in row["findings"]:
            lines.extend([
                "     " + _evidence(hit),
                "     " + _visible(hit["title"]) + " — " + _visible(hit["detail"]),
            ])
    return "\n".join(lines) + "\n"


_STYLE = """
*{box-sizing:border-box}
:root{--ink:#151932;--muted:#576279;--line:#dce2ef;--accent:#5746cc}
body{margin:0;background:#f3f5fb;color:var(--ink);
     font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
main{max-width:1100px;margin:auto;padding:36px 32px 52px}
h1,h2,p,dl,dd{margin:0}
h1{font-size:clamp(30px,5vw,42px);letter-spacing:-.04em;line-height:1.14}
h2{font-size:21px;letter-spacing:-.025em;margin:30px 0 12px}
code,.mono{font:12px/1.55 ui-monospace,Consolas,monospace}
header{border-radius:22px 22px 0 0;padding:26px 32px;color:white;
       background:radial-gradient(ellipse at top right,#3c347d 0,transparent 62%),#10142c}
.brand{font-size:19px;font-weight:660;display:flex;align-items:center;gap:10px;letter-spacing:-.03em}
.brand svg{width:25px;height:28px}
.source{display:flex;align-items:center;justify-content:space-between;gap:18px;margin-bottom:26px}
.source>span:last-child{border:1px solid #9993dc;border-radius:8px;padding:5px 12px;
                        font-size:13px;color:#f3f1ff}
.meta{display:flex;flex-wrap:wrap;gap:4px 18px;margin-top:12px;color:#ced1ed;overflow-wrap:anywhere}
.stats{background:white;padding:20px 26px;border:1px solid var(--line);border-top:0;
       border-radius:0 0 22px 22px;display:grid;gap:14px;grid-template-columns:repeat(5,1fr)}
.stats dt{font-size:13px;color:var(--muted);font-weight:550;display:flex;align-items:center;gap:7px}
.stats dd{font-size:32px;line-height:1.3;letter-spacing:-.025em;font-weight:640}
.stats>div+div{border-left:1px solid var(--line);padding-left:20px}
.match{--tone:#b23254;--wash:#fff0f4}
.review{--tone:#99530b;--wash:#fff4dc}
.clear{--tone:#087664;--wash:#e3f9f3}
.skipped{--tone:#555d75;--wash:#ecf0f5}
.stats dt:before{display:block;content:"";width:8px;height:8px;border-radius:50%;
                 background:var(--tone,var(--accent))}
.scope,footer{font-size:13px;color:var(--muted);margin-top:16px}
.scope{border-left:3px solid #7a6cf6;padding:2px 14px}
article,.manifest{border:1px solid var(--line);border-radius:15px;background:white}
article{padding:18px 22px;margin-bottom:12px}
.filename{font-weight:630;overflow-wrap:anywhere;white-space:pre-wrap}
article .filename{font-size:16px;flex:1}
.row{display:flex;align-items:center;gap:12px}
.index{color:var(--muted)}
.badge{color:var(--tone);background:var(--wash);font-size:12px;font-weight:650;padding:3px 9px;
       border-radius:6px}
.note{border-top:1px solid #e8ebf3;margin-top:12px;padding-top:12px;overflow-wrap:anywhere}
.note .mono{color:var(--accent);margin-bottom:4px}
.detail,.type{color:var(--muted)}
.manifest>div{padding:15px 22px;display:grid;align-items:center;gap:5px 14px;
              grid-template-columns:auto minmax(0,1fr) minmax(0,18%) auto}
.manifest>div+div{border-top:1px solid var(--line)}
.manifest code{grid-column:2/-1;color:var(--muted);overflow-wrap:anywhere}
.type{font-size:13px;overflow-wrap:anywhere}
footer{border-top:1px solid var(--line);padding-top:12px}
@media(max-width:700px){
  main{padding:14px 12px 28px}
  header{padding:20px}
  .stats{padding:16px;grid-template-columns:1fr 1fr;gap:10px 16px}
  .stats>div:first-child{grid-column:1/-1;border-bottom:1px solid var(--line);padding-bottom:8px}
  .stats>div+div{padding:0;border:none}
  .stats dd{font-size:26px}
  article,.manifest>div{padding:14px}
  .manifest>div{grid-template-columns:auto minmax(0,1fr) auto;gap:6px 9px}
  .manifest .type{grid-area:2/2/3/4}
  .row{gap:8px}
}
@media print{
  @page{margin:14mm}
  body{background:white;font-size:10pt}
  main{padding:0}
  header{background:white;color:var(--ink);padding:0 0 12px}
  .source{margin-bottom:8px}
  .source>span:last-child,.meta,.badge{color:var(--ink)}
  .stats{border:1px solid var(--line);display:flex;justify-content:space-between;padding:12px}
  .stats>div:first-child{border:none;padding:0}
  .stats>div+div{padding:0;border:none}
  .stats dd{font-size:18pt}
  h2{break-after:avoid}
  article,.manifest>div,.note,.stats{break-inside:avoid}
  article,.manifest>div{padding:10px}
}
"""


def _card(i: int, row: dict) -> str:
    status = row["status"]
    notes = []
    if status == "skipped":
        notes.append(f'<p class="note">{_safe(row["reason"])}</p>')
    for hit in row["findings"]:
        notes.append(
            f'<div class="note"><p class="mono">{_safe(_evidence(hit))}</p>'
            f'<strong>{_safe(hit["title"])}</strong>'
            f'<p class="detail">{_safe(hit["detail"])}</p></div>'
        )
    return (
        f'<article><div class="row"><span class="index mono">{i:03d}</span>'
        f'<span class="filename">{_safe(row["name"])}</span>'
        f'<span class="badge {status}">{_STATUSES[status]}</span></div>'
        + "".join(notes) + "</article>"
    )


def _entry(i: int, row: dict) -> str:
    status = row["status"]
    digest = "SHA-256  " + row["sha256"] if row["sha256"] else "File skipped • No digest"
    return (
        f'<div><span class="index mono">{i:03d}</span>'
        f'<span class="filename">{_safe(row["name"])}</span>'
        f'<span class="type">{_safe(row["kind"])} · {row["size"]:,} B</span>'
        f'<span class="badge {status}">{_STATUSES[status]}</span>'
        f'<code>{digest}</code></div>'
    )


def _html(report: dict) -> str:
    # This SVG is shipped with the app. No content from the report becomes markup.
    mark = files("sentinel").joinpath("web", "mark.svg").read_text(encoding="utf-8")
    summary = report["summary"]
    metrics = "".join(
        f'<div class="{key}"><dt>{label}</dt><dd>{summary[key]}</dd></div>'
        for key, label in {"total": "Files", **_STATUSES}.items()
    )
    cards = []
    entries = []
    for i, row in enumerate(report["results"], 1):
        if row["status"] != "clear":
            cards.append(_card(i, row))
        entries.append(_entry(i, row))
    evidence = "<h2>Findings and skipped files</h2>" + "".join(cards) if cards else ""
    inventory = '<div class="manifest">' + "".join(entries) + "</div>" if entries else "<p>No files in this scan.</p>"
    return f"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sentinel · Scan {report['id']}</title><style>{_STYLE}</style>
</head><body><main>
<header>
<div class="source"><span class="brand">{mark}Sentinel</span><span>{_SOURCES[report['source']]}</span></div>
<h1>File scan report</h1>
<div class="meta"><time datetime="{report['created_at']}">{_stamp(report)}</time>
<span>{summary['bytes']:,} input bytes</span><span class="mono">ID {report['id']}</span></div>
</header>
<dl class="stats">{metrics}</dl>
<p class="scope">{_SCOPE}</p>
{evidence}
<h2>File inventory</h2>
{inventory}
<footer>Input size includes skipped files. Review file names and SHA-256 digests before sharing.</footer>
</main></body></html>
"""


def render_report(report: dict, fmt: str) -> str:
    """Render a schema v1 report without modifying the input. Invalid data raises ValueError."""
    _validate(report)
    if fmt == "text":
        return _text(report)
    if fmt == "html":
        return _html(report)
    if fmt == "json":
        return json.dumps(report, indent=2, ensure_ascii=True, allow_nan=False) + "\n"
    raise ValueError("Unknown report format.")
