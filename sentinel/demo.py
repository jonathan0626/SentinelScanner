"""Original, inert studio fixtures. No disk reads or external samples."""

from __future__ import annotations

from collections.abc import Iterator
import json
import struct
import zlib

from .engine import Report, make_report, scan_bytes
from .rules import AMBER_LABEL, ATLAS_MARKER, INDIGO_LABEL, PRISM_MARKER, REFERENCE_DOCUMENT


def _swatch(width: int, height: int) -> bytes:
    """Build a small RGB gradient PNG for both normal and mislabeled examples."""
    def chunk(tag: bytes, body: bytes) -> bytes:
        return struct.pack(">I", len(body)) + tag + body + struct.pack(">I", zlib.crc32(tag + body))

    header = struct.pack(">2I5B", width, height, 8, 2, 0, 0, 0)
    rows = bytearray()
    for y in range(height):
        rows.append(0)
        for x in range(width):
            rows.extend((x * 255 // width, y * 255 // height, 180))
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", header)
        + chunk(b"IDAT", zlib.compress(rows))
        + chunk(b"IEND", b"")
    )


def _series(label: str, count: int) -> bytes:
    return "".join(f"{label} {n:04d} | row {n % 17} | column {n % 8}\n" for n in range(count)).encode()


def demo_files() -> Iterator[tuple[str, bytes]]:
    """Generate a reproducible collection of 24 harmless in-memory files."""
    yield "atlas-sync.bin", b"\x00" * 128 + ATLAS_MARKER + _series("Atlas", 1120) + AMBER_LABEL
    yield "invoice-preview.pdf.txt", _series("Sample line item", 69)
    yield "palette-lock.json", json.dumps({
        "fixture": INDIGO_LABEL.decode().upper(),
        "swatches": [f"blue-{i:03d}" for i in range(96)],
    }, indent=2).encode()
    yield "release-notes.md", b"# Studio release\n\n" + _series("Revision", 91)
    yield "waterfall.png", _swatch(96, 72)
    yield "studio-proof.txt", REFERENCE_DOCUMENT
    yield "board-export.jpg", _swatch(75, 48)
    yield "tileset.bin", bytes(range(256)) * 32 + PRISM_MARKER
    yield "studio-grid.csv", b"row,column\n1,2\n2,\x003\n"
    yield "weekly-brief.md", b"# Weekly brief\n\nReview layout and typography.\n"
    yield "print-run.csv", b"piece,copies\n" + b"".join(
        f"poster-{n:04d},{n % 9 + 1}\n".encode() for n in range(512)
    )
    yield "draft-index.json", json.dumps({"drafts": list(range(256))}).encode()
    yield "render-history.log", _series("Render", 2178)
    yield "studio-tokens.json", b'{"accent":"orchid","radius":12}'
    yield "poster-grid.png", _swatch(88, 104)
    yield "handoff.txt", _series("Asset", 219)
    yield "line-heights.csv", b"style,height\nbody,18\nsubtitle,24\ntitle,40\n"
    yield "layout-spec.md", b"# Spacing\n\n" + _series("Grid", 32)
    yield "image-cache.bin", bytes(range(32)) * 512
    yield "color-study.png", _swatch(128, 96)
    yield "print-queue.log", _series("Print", 886)
    yield "proof-settings.toml", b'format = "A4"\nmargin = 15\n'
    yield "media-index.json", json.dumps({"sizes": [12, 24, 48, 96]}).encode()
    yield "archive-notes.txt", _series("Edition", 46)


def demo_report() -> Report:
    """Apply the same inspection path used by actual user files."""
    return make_report((scan_bytes(name, data) for name, data in demo_files()), "demo")
