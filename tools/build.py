"""Create a self-contained Python zipapp from an explicit list of files."""

from __future__ import annotations

from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from sentinel.server import WEB_ASSETS

ROOT = Path(__file__).resolve().parents[1]
MODULES = ("__init__", "__main__", "cli", "demo", "engine", "paths", "reports", "rules", "server")
NOTICES = ("Geist-OFL.txt", "Lucide-ISC.txt")
ENTRY = b"from sentinel.cli import main\nraise SystemExit(main())\n"


def build(output: Path) -> None:
    """Bundle only the application and required third-party license notices."""
    payload = {"__main__.py": ENTRY}
    sources = [
        *(f"sentinel/{module}.py" for module in MODULES),
        *(f"sentinel/web/{name}" for name in WEB_ASSETS),
        *(f"licenses/{notice}" for notice in NOTICES),
    ]
    for name in sources:
        source = ROOT / name
        if source.is_symlink() or not source.resolve().is_relative_to(ROOT):
            raise ValueError(f"Unexpected file location for {name}")
        payload[name] = source.read_bytes()

    output.parent.mkdir(parents=True, exist_ok=True)
    with ZipFile(output, "w") as archive:
        # Stable timestamps and ordering make repeated local builds comparable.
        for name, data in sorted(payload.items()):
            archive.writestr(ZipInfo(name), data, compress_type=ZIP_DEFLATED, compresslevel=9)


if __name__ == "__main__":
    build(ROOT / "dist" / "sentinel.pyz")
    print("Built dist/sentinel.pyz")
