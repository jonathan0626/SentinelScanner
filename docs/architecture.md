# How a file becomes a finding

The dashboard and CLI connect to the same in-memory scanner. Each boundary has one job. Filesystem code owns paths, the engine owns observations and the exporter owns presentation.

```mermaid
flowchart LR
    UI[Dashboard] -->|Names and bytes| HTTP[Loopback server]
    CLI[Command line] --> Paths[Bounded file reader]
    HTTP --> E[Inspection engine]
    Paths --> E
    Fixtures[Sample generator] --> E
    Rules[Rule catalog] --> E
    E --> R[Report v1]
    R --> UI
    R --> V[Export validation]
    V --> Formats[JSON / HTML / Text]
```

## Inspect a file

1. [`paths.py`](../sentinel/paths.py) reads regular files one at a time. [`server.py`](../sentinel/server.py) accepts selected bytes over loopback. Neither entry point passes a folder path to the engine.
2. [`engine.py`](../sentinel/engine.py) computes one SHA-256 digest and one ASCII-folded buffer. Case folding preserves byte positions. Header checks are intentionally shallow.
3. Each immutable rule in [`rules.py`](../sentinel/rules.py) returns its first hit or no observation. All ten rules run. Multiple rules can report evidence for one file.
4. A direct match takes priority over review. A skipped item has no digest and includes a reason. The result keeps all findings regardless of the display status.

### Worked example

The [generator](../sentinel/demo.py) creates `atlas-sync.bin` in memory. It starts with 128 padding bytes followed by the Atlas sequence. A separate text label follows the generated data.

| Rule | Method | Zero-based offset |
| --- | --- | ---: |
| `BYTE-001` | Exact byte sequence | 128 |
| `TEXT-001` | ASCII case-insensitive label | 34,201 |

The dashboard draws a marker relative to the file length for each offset. A fingerprint describes the whole file, so its offset is `null`. Filename checks also have no offset.

![Two pieces of evidence in the file details dialog](images/evidence.webp)

## Dashboard

[`app.js`](../sentinel/web/app.js) handles events, routing and in-memory history. [`model.js`](../sentinel/web/model.js) applies search, status filters, sorting and pagination without mutating the report. Row references retain their original indices so files with the same name resolve independently. [`views.js`](../sentinel/web/views.js) renders the result table, distribution chart, catalog and dialogs.

The live [HTTP client](../sentinel/web/api.js) and [offline adapter](../tools/preview-api.js) present the same sample to the UI. The portable walkthrough embeds precomputed exports and omits the HTTP client and file inputs.

| Local endpoint | Purpose |
| --- | --- |
| `GET /api/demo` | Generate and inspect the 24 samples in memory |
| `GET /api/rules` | List rule descriptions, IDs, priorities and methods |
| `POST /api/scan` | Accept a bounded JSON array of names and base64 file contents inside `files` |
| `POST /api/export?format=html` | Validate and format the submitted report. Also accepts `json` and `text` |

## Report contract

A version 1 report carries an ID, UTC timestamp, source, totals and ordered rows. Each inspected row records a leaf name, size, type hint, digest, status and findings. The byte total includes known sizes of skipped files. The browser exports the entire report even when a table filter is active.

[`reports.py`](../sentinel/reports.py) checks the allowed fields, types, counts, digest format, offsets and status consistency. It escapes HTML and makes control characters visible. A valid report can be edited by its owner and carries no guarantee of authenticity.
