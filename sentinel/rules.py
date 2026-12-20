"""Small, auditable checks for static file triage.

Every positive reference is invented for this application. Heuristics flag
properties worth reviewing without attributing intent to a file's author.
"""

from __future__ import annotations

from codecs import utf_8_decode
from collections.abc import Callable
from dataclasses import dataclass
from hashlib import sha256
from typing import Literal, TypedDict

Method = Literal["hash", "bytes", "text", "heuristic"]
Severity = Literal["high", "medium", "low"]


class RuleInfo(TypedDict):
    id: str
    title: str
    method: Method
    severity: Severity
    description: str
    synthetic: bool


@dataclass(frozen=True, slots=True)
class Sample:
    name: str
    content: bytes
    digest: str
    kind: str
    folded: bytes  # One ASCII case fold per file, preserving all byte offsets.


@dataclass(frozen=True, slots=True)
class Hit:
    detail: str
    offset: int | None = None


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    title: str
    method: Method
    severity: Severity
    description: str
    check: Callable[[Sample], Hit | None]


# Original inert fixtures. No external definitions, pattern downloads or
# executable test samples are needed to exercise the three matching methods.
REFERENCE_DOCUMENT = (
    b"Sentinel Studio | proof sheet 01\n"
    b"Swatches: glacier, cornflower, orchid.\n"
    b"This is an inert reference file for the local file inspector.\n"
)
_REFERENCE_HASH = sha256(REFERENCE_DOCUMENT).hexdigest()
ATLAS_MARKER = b"\x00SNTL\x1fATLAS\xff\x00"
PRISM_MARKER = b"\x00SNTL\x1fPRISM\xfe\x00"
AMBER_LABEL = b"sentinel:calibration=amber"
INDIGO_LABEL = b"sentinel:fixture=indigo"

_HEADERS = {
    "PNG": (b"\x89PNG\r\n\x1a\n",),
    "JPEG": (b"\xff\xd8\xff",),
    "GIF": (b"GIF87a", b"GIF89a"),
    "PDF": (b"%PDF-",),
    "ZIP": (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"),
}
_EXPECTED_KIND = {
    "png": "PNG", "jpg": "JPEG", "jpeg": "JPEG",
    "gif": "GIF", "pdf": "PDF", "zip": "ZIP",
}
_TEXT_KINDS = {
    "txt": "Text", "log": "Log", "json": "JSON", "md": "Markdown",
    "csv": "CSV", "tsv": "TSV", "xml": "XML", "toml": "TOML",
}
_DOCUMENT_TYPES = frozenset(_EXPECTED_KIND) | {"doc", "docx", "pptx", "xlsx", "rtf"}
_OUTER_TYPES = frozenset(_TEXT_KINDS) | {
    "app", "bat", "bin", "cmd", "exe", "jar", "js", "lnk", "msi", "ps1", "scr", "sh", "vbs",
}
_WIDE_BOMS = (b"\xff\xfe", b"\xfe\xff", b"\x00\x00\xfe\xff")
_BIDI_CONTROLS = frozenset(chr(c) for c in (*range(0x202A, 0x202F), *range(0x2066, 0x206A)))


def _extension(name: str) -> str:
    return name.rpartition(".")[2].lower().rstrip(" ") if "." in name else ""


def file_kind(name: str, content: bytes) -> str:
    """A display hint from leading bytes and filename, never a format guarantee."""
    if not content:
        return "Empty"
    for kind, prefixes in _HEADERS.items():
        if content.startswith(prefixes):
            return kind
    if content.startswith(_WIDE_BOMS):
        return "Text"
    if b"\x00" in content or _extension(name) == "bin":
        return "Binary"
    # A partial multibyte character at the probe boundary is inconclusive.
    probe = content[:4096]
    try:
        utf_8_decode(probe, "strict", len(probe) == len(content))
    except UnicodeDecodeError:
        return "Binary"
    return _TEXT_KINDS.get(_extension(name), "Text")


def _fingerprint(sample: Sample) -> Hit | None:
    if sample.digest == _REFERENCE_HASH:
        return Hit("The full SHA-256 digest equals the built-in color proof fingerprint.")
    return None


def _sequence(marker: bytes, *, text: bool = False) -> Callable[[Sample], Hit | None]:
    """Return at most one finding per marker, even if repeated across a file."""
    def check(sample: Sample) -> Hit | None:
        buffer = sample.folded if text else sample.content
        offset = buffer.find(marker)
        if offset == -1:
            return None
        if text:
            return Hit("Found a synthetic label using ASCII case-insensitive matching.", offset)
        return Hit(f"Found an exact {len(marker)}-byte demo sequence.", offset)

    return check


def _extension_pair(sample: Sample) -> Hit | None:
    stem, _, _ = sample.name.rpartition(".")
    if _extension(stem) in _DOCUMENT_TYPES and _extension(sample.name) in _OUTER_TYPES:
        return Hit("An apparent document, image or archive suffix precedes the final suffix.")
    return None


def _direction(sample: Sample) -> Hit | None:
    if any(c in _BIDI_CONTROLS for c in sample.name):
        return Hit("Direction controls can change how the filename appears on screen.")
    return None


def _mismatch(sample: Sample) -> Hit | None:
    expected = _EXPECTED_KIND.get(_extension(sample.name))
    if expected and sample.kind != expected:
        if sample.kind in _HEADERS:
            detail = f"The extension suggests {expected}, but the header matches {sample.kind}."
        else:
            detail = f"The file does not start with a recognized {expected} header."
        return Hit(detail, 0 if sample.content else None)
    return None


def _embedded_zero(sample: Sample) -> Hit | None:
    if _extension(sample.name) in _TEXT_KINDS and not sample.content.startswith(_WIDE_BOMS):
        offset = sample.content.find(b"\x00")
        if offset != -1:
            return Hit("A zero byte appears in a file with a text extension.", offset)
    return None


def _trailing_character(sample: Sample) -> Hit | None:
    if sample.name.endswith((" ", ".")):
        return Hit("Some systems strip a trailing space or period from a filename.")
    return None


RULES = (
    Rule("HASH-001", "Reference fingerprint", "hash", "high",
         "Match the exact SHA-256 digest of a synthetic color proof.", _fingerprint),
    Rule("BYTE-001", "Atlas frame marker", "bytes", "high",
         "Find the Atlas demo sequence anywhere in the file.", _sequence(ATLAS_MARKER)),
    Rule("BYTE-002", "Prism block marker", "bytes", "high",
         "Find the Prism demo sequence anywhere in the file.", _sequence(PRISM_MARKER)),
    Rule("TEXT-001", "Amber calibration label", "text", "medium",
         "Look for the Amber fixture label, ignoring ASCII case.", _sequence(AMBER_LABEL, text=True)),
    Rule("TEXT-002", "Indigo fixture label", "text", "medium",
         "Look for the Indigo fixture label, ignoring ASCII case.", _sequence(INDIGO_LABEL, text=True)),
    Rule("HEUR-001", "Double extension", "heuristic", "medium",
         "Flag a document, image or archive suffix followed by a text, binary or script suffix.", _extension_pair),
    Rule("HEUR-002", "Directional formatting", "heuristic", "medium",
         "Flag Unicode direction embeddings, overrides or isolates in the name.", _direction),
    Rule("HEUR-003", "Header mismatch", "heuristic", "medium",
         "Check PDF, PNG, JPEG, GIF and ZIP names against common header bytes.", _mismatch),
    Rule("HEUR-004", "Unexpected zero byte", "heuristic", "low",
         "Find NUL in common text formats, excluding UTF-16 and UTF-32 byte order marks.", _embedded_zero),
    Rule("HEUR-005", "Ambiguous filename", "heuristic", "low",
         "Check whether a name ends in a space or period.", _trailing_character),
)


def rule_catalog() -> list[RuleInfo]:
    """Return detached metadata without exposing contents or callable objects."""
    return [
        RuleInfo(
            id=rule.id,
            title=rule.title,
            method=rule.method,
            severity=rule.severity,
            description=rule.description,
            synthetic=rule.method != "heuristic",
        )
        for rule in RULES
    ]
