"""A local-only HTTP interface for the scanner. Uploaded bytes stay in memory."""

from __future__ import annotations

import base64
import binascii
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from threading import BoundedSemaphore
from typing import Any

from .demo import demo_report
from .engine import MAX_FILE_BYTES, Report, make_report, scan_bytes
from .reports import render_report
from .rules import rule_catalog

HOST = "127.0.0.1"
WEB_ROOT = files("sentinel").joinpath("web")
MIB = 1024 * 1024
MAX_FILES = 50
MAX_TOTAL_BYTES = 20 * MIB
# Base64 plus bounded JSON overhead, including escaped names.
MAX_SCAN_BODY = 4 * ((MAX_TOTAL_BYTES + 2) // 3) + MIB
MAX_EXPORT_BODY = 4 * MIB
FORMATS = {
    "json": ("application/json", "json"),
    "text": ("text/plain", "txt"),
    "html": ("text/html", "html"),
}
WEB_ASSETS = {
    "index.html": "text/html; charset=utf-8",
    "mark.svg": "image/svg+xml",
    "field.svg": "image/svg+xml",
    "geist.ttf": "font/ttf",
    "stack.webp": "image/webp",
    "styles.css": "text/css",
    "responsive.css": "text/css",
    "theme.js": "text/javascript",
    "app.js": "text/javascript",
    "api.js": "text/javascript",
    "model.js": "text/javascript",
    "views.js": "text/javascript",
    "icons.js": "text/javascript",
}
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; "
    "img-src 'self'; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; "
    "base-uri 'none'; form-action 'none'"
)


class RequestError(Exception):
    def __init__(self, status: int, message: str):
        self.status = status
        super().__init__(message)


def _assets() -> dict[str, tuple[str, bytes]]:
    """Map fixed URLs to bundled resources. No request path is a filesystem path."""
    assets = {}
    for name, mime in WEB_ASSETS.items():
        item = WEB_ROOT.joinpath(name)
        if not item.is_file() or getattr(item, "is_symlink", lambda: False)():
            continue
        assets["/" + name] = (mime, item.read_bytes())
    if "/index.html" not in assets:
        raise FileNotFoundError("Missing dashboard entry point")
    assets["/"] = assets["/index.html"]
    return assets


def _object(fields: list[tuple[str, Any]]) -> dict:
    record = dict(fields)
    if len(record) != len(fields):
        raise ValueError("Duplicate field")
    return record


def _invalid_constant(_: str) -> None:
    raise ValueError("Non-finite number")


def _scan(payload: dict) -> Report:
    files = payload.get("files")
    if set(payload) != {"files"} or not isinstance(files, list) or not files:
        raise RequestError(400, "Select at least one file.")
    if len(files) > MAX_FILES:
        raise RequestError(413, "Select at most 50 files per scan.")

    remaining = MAX_TOTAL_BYTES
    results = []
    for entry in files:
        if not isinstance(entry, dict) or set(entry) != {"name", "data"}:
            raise RequestError(400, "Each file needs a name and base64 data.")
        name, encoded = entry["name"], entry["data"]
        if (
            not isinstance(name, str)
            or not 1 <= len(name) <= 255
            or not name.strip()
            or name in (".", "..")
            or re.search(r"[\\/:]|[\x00-\x1f\x7f\ud800-\udfff]", name)
        ):
            raise RequestError(400, "Use file names without paths, up to 255 characters.")
        if not isinstance(encoded, str):
            raise RequestError(400, "Expected base64 file data.")
        if len(encoded) > 4 * ((MAX_FILE_BYTES + 2) // 3):
            raise RequestError(413, "Each file must be 8 MiB or less.")
        try:
            content = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError):
            raise RequestError(400, "Invalid base64 file data.") from None
        if len(content) > MAX_FILE_BYTES:
            raise RequestError(413, "Each file must be 8 MiB or less.")
        remaining -= len(content)
        if remaining < 0:
            raise RequestError(413, "Select no more than 20 MiB in total.")
        results.append(scan_bytes(name, content))
        del content
    return make_report(results, "files")


class LocalServer(ThreadingHTTPServer):
    """Reserve capacity for assets while scans or report downloads are active."""

    def __init__(self, port: int):
        self.assets = _assets()
        self._connections = BoundedSemaphore(16)
        self.jobs = BoundedSemaphore(2)
        super().__init__((HOST, port), Handler)
        self.authority = HOST if self.server_port == 80 else f"{HOST}:{self.server_port}"

    def process_request(self, request, client_address):
        if not self._connections.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._connections.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._connections.release()


class Handler(BaseHTTPRequestHandler):
    server: LocalServer
    timeout = 15
    server_version = "Sentinel"
    sys_version = ""

    def log_message(self, format, *args):
        # Paths, queries and client-provided text must stay out of terminal logs.
        return

    def _send(self, status: int, mime: str, data: bytes, filename: str | None = None):
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Referrer-Policy", "same-origin")
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _json(self, payload: dict, status: int = 200):
        self._send(status, "application/json; charset=utf-8", json.dumps(payload).encode("utf-8"))

    def send_error(self, code, message=None, explain=None):
        # Replace the built-in error pages, which can reflect request text.
        self.close_connection = True
        self._json({"error": "Unsupported HTTP request."}, code)

    def _check_source(self):
        if self.headers.get_all("Host", []) != [self.server.authority]:
            raise RequestError(403, "Open this dashboard using its local URL.")
        origins = self.headers.get_all("Origin", [])
        if (self.command == "POST" or origins) and origins != ["http://" + self.server.authority]:
            raise RequestError(403, "Use the local dashboard to send requests.")
        if self.headers.get("Sec-Fetch-Site", "none") not in {"same-origin", "none"}:
            raise RequestError(403, "Cross-site requests are blocked.")

    def _read_json(self, limit: int) -> dict:
        content_types = self.headers.get_all("Content-Type", [])
        if (
            len(content_types) != 1
            or self.headers.get_content_type() != "application/json"
            or self.headers.get_content_charset("utf-8") != "utf-8"
            or "Content-Encoding" in self.headers
        ):
            raise RequestError(415, "Send UTF-8 application/json.")
        if "Transfer-Encoding" in self.headers:
            raise RequestError(400, "Chunked requests are not supported.")
        lengths = self.headers.get_all("Content-Length", [])
        if not lengths:
            raise RequestError(411, "Content-Length is required.")
        if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,10}", lengths[0]):
            raise RequestError(400, "Invalid Content-Length.")
        length = int(lengths[0])
        if length > limit:
            message = (
                "Input too large. Use at most 50 files, 8 MiB each, 20 MiB total."
                if limit == MAX_SCAN_BODY else "Report exceeds 4 MiB."
            )
            raise RequestError(413, message)
        raw = self.rfile.read(length)
        self._body_consumed = True
        if len(raw) != length:
            raise RequestError(400, "Incomplete request body.")
        try:
            data = json.loads(
                raw.decode("utf-8"), object_pairs_hook=_object, parse_constant=_invalid_constant
            )
        except (ValueError, RecursionError):
            raise RequestError(400, "Invalid JSON.") from None
        if not isinstance(data, dict):
            raise RequestError(400, "Expected a JSON object.")
        return data

    def _get(self, path: str):
        if path == "/api/demo":
            self._json(demo_report())
        elif path == "/api/rules":
            self._json({"rules": rule_catalog()})
        elif path in self.server.assets:
            self._send(200, *self.server.assets[path])
        else:
            raise RequestError(404, "Resource not found.")

    def _post(self, path: str, query: str):
        if path == "/api/scan" and not query:
            self._json(_scan(self._read_json(MAX_SCAN_BODY)))
        elif path == "/api/export":
            fmt = query.removeprefix("format=")
            if not query.startswith("format=") or fmt not in FORMATS:
                raise RequestError(400, "Choose json, text or html.")
            payload = self._read_json(MAX_EXPORT_BODY)
            try:
                body = render_report(payload, fmt).encode("utf-8")
            except (ValueError, RecursionError, OverflowError):
                raise RequestError(400, "Invalid report.") from None
            mime, ext = FORMATS[fmt]
            self._send(200, f"{mime}; charset=utf-8", body, f"sentinel-report.{ext}")
        else:
            raise RequestError(404, "Resource not found.")

    def _finish_rejection(self):
        # On Windows, closing with an unread request body may reset the socket
        # before the client receives the error. Discard one small pending write
        # without parsing it or waiting on an unbounded upload.
        self.close_connection = True
        if self.command != "POST" or self._body_consumed:
            return
        lengths = self.headers.get_all("Content-Length", [])
        if (len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,5}", lengths[0])
                or "Transfer-Encoding" in self.headers):
            return
        try:
            self.connection.settimeout(0.2)
            self.rfile.read1(min(int(lengths[0]), 8192))
        except OSError:
            pass

    def _dispatch(self):
        self._body_consumed = False
        try:
            self._check_source()
            if not self.path.startswith("/") or "#" in self.path:
                raise RequestError(400, "Expected a local path.")
            path, _, query = self.path.partition("?")
            if self.command != "POST":
                self._get(path)
            else:
                if not self.server.jobs.acquire(blocking=False):
                    raise RequestError(429, "Scanner busy. Try again shortly.")
                try:
                    self._post(path, query)
                finally:
                    self.server.jobs.release()
        except RequestError as exc:
            self._json({"error": str(exc)}, exc.status)
            self._finish_rejection()
        except (ConnectionError, TimeoutError):
            self.close_connection = True

    do_GET = do_HEAD = do_POST = _dispatch


def create_server(port: int = 8765) -> LocalServer:
    """Use port 0 to request an ephemeral port for local integration tests."""
    return LocalServer(port)


def serve(port: int = 8765) -> None:
    with create_server(port) as server:
        print(f"Sentinel Scanner · http://{server.authority}/", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
