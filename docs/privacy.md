# Privacy and scope

Sentinel is an educational file inspector. Use it on files you are allowed to read. Keep the service on a trusted, single-user machine.

## What moves where

| Mode | Input | Persistence |
| --- | --- | --- |
| Offline HTML | An embedded sample report | Theme preference and reports you download |
| Local dashboard | Selected file names and bytes sent to `127.0.0.1` | Up to ten reports in tab memory, theme preference and downloads |
| CLI | Local paths you specify | Standard output or a new output file |

The dashboard downloads no external scripts, fonts or signatures. Its server binds to loopback, checks the Host and Origin headers, and serves a fixed list of assets. The scan endpoint accepts file bytes and rejects filesystem paths. It does not write uploaded files, maintain a database or log request paths.

The dashboard is designed for a single local operator. Do not expose it through a public host, shared proxy or tunnel. A program already running on the host can make local requests.

## Before sharing a report

- Reports retain file names, sizes, type hints, timestamps, findings and digests. Names can identify people or projects. Matching digests can link a file across reports.
- File contents and folder paths are excluded. Two files from different directories can share a displayed name. Compare digests and row numbers.
- Clearing history removes the current report and discards pending results, even if a response arrives later. The browser stops reading selected files. The local service can finish processing bytes it has already received. Downloads, terminal logs and clipboard contents remain under your control.
- Use `python -m sentinel demo` for public examples. It generates its own inert data in memory.

## Limits of the checks

The sample signatures identify invented reference data. The file checks look for paired extensions, Unicode direction controls, selected header mismatches, unexpected zero bytes in text and trailing spaces or periods. Ordinary files may trigger them.

The scanner performs no execution, archive extraction, cleanup, quarantine or background monitoring. It has no live threat feed. Use dedicated security tools and your normal handling procedures for untrusted files.

The CLI skips links, reparse points and non-regular files. It checks that a file still refers to the same object when opened and compares size and modification time after reading. Scan stable directories you control. A changing filesystem can invalidate observations.
