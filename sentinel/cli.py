"""Terminal entry point. Bind a local dashboard or produce a single report."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .demo import demo_report
from .paths import ScanLimitError, scan_paths
from .reports import render_report


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel",
        description="Inspect files locally without running them.",
        epilog="Exit codes: 0 complete, 1 incomplete, 2 usage or I/O error, 3 threshold met.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve", help="Serve the dashboard on 127.0.0.1.")
    serve.add_argument("--port", type=int, default=8765, help="Local port (default: 8765).")
    scan = commands.add_parser("scan", help="Inspect files and folders recursively.")
    scan.add_argument("paths", type=Path, nargs="+", metavar="PATH")
    demo = commands.add_parser("demo", help="Inspect the built-in synthetic sample set.")
    for command in (scan, demo):
        command.add_argument("--format", choices=("text", "json", "html"), default="text")
        command.add_argument("-o", "--output", type=Path, help="Create a new UTF-8 report file.")
        command.add_argument(
            "--fail-on", choices=("match", "review"),
            help="Exit 3 for matches, or for both matches and review items with 'review'.",
        )
    return parser


def _emit(report: dict, fmt: str, output: Path | None) -> None:
    rendered = render_report(report, fmt)
    if output is None:
        # Windows consoles and redirected output may have different encodings.
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8")
        sys.stdout.write(rendered)
        if not rendered.endswith("\n"):
            sys.stdout.write("\n")
    else:
        # Never clobber a sample, old report, or a symlink target.
        with output.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(rendered)


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "serve":
            from .server import serve

            if not 1 <= args.port <= 65535:
                parser.error("--port must be between 1 and 65535")
            serve(args.port)
            return 0
        report = demo_report() if args.command == "demo" else scan_paths(args.paths)
        summary = report["summary"]
        if not summary["total"]:
            print("No files found in the selection.", file=sys.stderr)
            return 1
        _emit(report, args.format, args.output)
        if summary["skipped"]:
            return 1
        if args.fail_on and (summary["match"] or (args.fail_on == "review" and summary["review"])):
            return 3
        return 0
    except KeyboardInterrupt:
        return 130
    except ScanLimitError as exc:
        print(str(exc), file=sys.stderr)
    except FileExistsError:
        print("Output already exists. Choose a new file.", file=sys.stderr)
    except OSError:
        if args.command == "serve":
            print("Cannot start the dashboard. Check the port and web assets.", file=sys.stderr)
        else:
            print("Cannot write the report.", file=sys.stderr)
    except ValueError:
        print("Unable to validate report data.", file=sys.stderr)
    return 2
