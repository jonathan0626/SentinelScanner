"""Bounded, in-memory file inspection shared by the CLI and local dashboard."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime, timezone
from hashlib import sha256
import re
from secrets import token_hex
from typing import Literal, NotRequired, TypedDict

from .rules import RULES, Method, Sample, Severity, file_kind

MAX_FILE_BYTES = 8 * 1024 * 1024
Source = Literal["demo", "files", "cli"]
Status = Literal["match", "review", "clear", "skipped"]


class Finding(TypedDict):
    rule_id: str
    title: str
    method: Method
    severity: Severity
    detail: str
    offset: int | None


class ScanResult(TypedDict):
    name: str
    size: int
    sha256: str | None
    kind: str
    status: Status
    findings: list[Finding]
    reason: NotRequired[str]


class Summary(TypedDict):
    total: int
    match: int
    review: int
    clear: int
    skipped: int
    bytes: int


class Report(TypedDict):
    schema_version: Literal[1]
    id: str
    created_at: str
    source: Source
    summary: Summary
    results: list[ScanResult]


def _leaf(name: str) -> str:
    """Treat both separator styles as paths, regardless of the host platform."""
    leaf = name.replace("\\", "/").rsplit("/", 1)[-1]
    # Strip Windows drive-relative prefixes (including chained prefixes)
    # without changing ordinary POSIX filenames that contain a colon.
    leaf = re.sub(r"^(?:[A-Za-z]:)+", "", leaf)
    return "unnamed" if leaf in {"", ".", ".."} else leaf


def _display_name(leaf: str) -> str:
    # Check the real basename for directional controls before redacting them.
    if len(leaf) > 255:
        leaf = leaf[:206] + "…" + leaf[-48:]
    visible = "".join(c if c.isprintable() else "\ufffd" for c in leaf)
    return visible if visible.strip() else "unnamed"


def skipped(name: str, size: int, reason: str) -> ScanResult:
    """Represent an uninspected item. Pass a fixed public reason, not an exception."""
    if size < 0:
        raise ValueError("Input size cannot be negative.")
    if (
        len(reason) > 256 or not reason.strip() or not reason.isprintable()
        or "/" in reason or "\\" in reason
    ):
        reason = "File could not be inspected."
    return ScanResult(
        name=_display_name(_leaf(name)),
        size=size,
        sha256=None,
        kind="Unknown",
        status="skipped",
        findings=[],
        reason=reason,
    )


def scan_bytes(name: str, data: bytes) -> ScanResult:
    """Inspect one buffer. Never execute, unpack, modify or retain the input."""
    if len(data) > MAX_FILE_BYTES:
        return skipped(name, len(data), "File exceeds the 8 MiB inspection limit.")

    leaf = _leaf(name)
    digest = sha256(data).hexdigest()
    kind = file_kind(leaf, data)
    sample = Sample(leaf, data, digest, kind, data.lower())
    findings: list[Finding] = []
    status: Status = "clear"
    for rule in RULES:
        hit = rule.check(sample)
        if hit is None:
            continue
        findings.append(Finding(
            rule_id=rule.id,
            title=rule.title,
            method=rule.method,
            severity=rule.severity,
            detail=hit.detail,
            offset=hit.offset,
        ))
        if rule.method != "heuristic":
            status = "match"
        elif status == "clear":
            status = "review"

    return ScanResult(
        name=_display_name(leaf),
        size=len(data),
        sha256=digest,
        kind=kind,
        status=status,
        findings=findings,
    )


def make_report(results: Iterable[ScanResult], source: Source) -> Report:
    """Roll up one pass over results. Bytes include known sizes of skipped inputs."""
    if source not in {"demo", "files", "cli"}:
        raise ValueError("Unknown report source.")
    rows = list(results)
    summary = Summary(total=len(rows), match=0, review=0, clear=0, skipped=0, bytes=0)
    for row in rows:
        summary[row["status"]] += 1
        summary["bytes"] += row["size"]
    return Report(
        schema_version=1,
        id=token_hex(6),
        created_at=datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        source=source,
        summary=summary,
        results=rows,
    )
