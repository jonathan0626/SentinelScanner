![Sentinel Scanner — Local static file analysis](docs/images/cover.webp)

<p align="center">
  <a href="https://jonathan0626.github.io/SentinelScanner/"><img src="./docs/images/demo.svg" width="232" alt="Explore the Sentinel Scanner sample report"></a>
  <br>
  <sub>Explore 24 generated files. To inspect your own files, run Sentinel locally.</sub>
</p>

<p align="center">
  <a href="https://github.com/jonathan0626/SentinelScanner/releases/download/v1.0.0/Sentinel-Preview.html"><strong>Download offline</strong></a>
  &nbsp; · &nbsp;
  <a href="#quick-start">Quick start</a>
  &nbsp; · &nbsp;
  <a href="docs/architecture.md">Architecture</a>
  &nbsp; · &nbsp;
  <a href="docs/privacy.md">Privacy</a>
</p>

Why would a file named `board-export.jpg` need review? Its first bytes identify a PNG. Sentinel shows the evidence behind each finding in a local dashboard, a Python CLI and portable reports.

<picture>
  <source media="(max-width: 767px)" srcset="./docs/images/dashboard-mobile.webp">
  <img src="./docs/images/dashboard.webp" width="100%" alt="Sentinel Scanner shows three files for review, including board-export.jpg, whose PNG header conflicts with its .jpg extension.">
</picture>

<p align="center">
  <a href="docs/images/desktop.webp">Desktop</a> ·
  <a href="docs/images/mobile.webp">Mobile</a> ·
  <a href="docs/images/evidence.webp">File details</a> ·
  <a href="docs/images/rules.webp">Rule library</a>
</p>

## Quick start

**Try the sample** in the [live dashboard](https://jonathan0626.github.io/SentinelScanner/) or download `Sentinel-Preview.html` for offline use. Both use a fixed report with synthetic data. Filter the results, open a finding and compare its evidence with the rule library.

In the live dashboard and new local builds, search also covers finding details and reasons for skipped files. Press Enter on a page control to focus the first file on the next page.

Build the public preview with `python -m tools.preview --site`. Only `dist/site/index.html` goes to GitHub Pages.

**Scan your own files** with Python 3.11 or newer. From the repository root, run

```sh
python -m sentinel serve
```

Open [127.0.0.1:8765](http://127.0.0.1:8765/). Choose files or a folder, then select a row to inspect its SHA-256 digest and the rules it triggered. Stop the server with `Ctrl+C`.

Prefer a single file? Download [sentinel.pyz](https://github.com/jonathan0626/SentinelScanner/releases/download/v1.0.0/sentinel.pyz) and run `python sentinel.pyz serve`. Both versions use the Python standard library.

## Read a scan

The sample runs **24 generated files** through the same engine as local scans. Seven files produce eight findings. Open `atlas-sync.bin` to see a byte pattern at offset 128 and a second marker near the end of the file.

| Result | Sample | Interpretation |
| --- | ---: | --- |
| Matched | 4 | A synthetic fingerprint, byte sequence or text marker matched. |
| Review | 3 | A file property needs context, such as a mismatch between its extension and header. |
| Clear | 17 | None of the ten built-in checks triggered. |
| Skipped | 0 | The CLI could not inspect the item. Check its recorded reason. |

**Scope** · Sentinel demonstrates static inspection with five synthetic signatures and five file checks. It never runs files or unpacks archives. A clear result cannot establish safety.

## Command line

```sh
python -m sentinel demo --format html -o sample-report.html
python -m sentinel scan README.md --format json
python -m sentinel scan ./docs --fail-on review
```

Export the full report as printable HTML, JSON or plain text. Output paths must be new. Reports contain filenames and digests, so review them before sharing.

| Interface | Files | Batch | Per file |
| --- | ---: | ---: | ---: |
| Dashboard | 50 | 20 MiB | 8 MiB |
| CLI | 512 | 256 MiB | 8 MiB |

## Engineering

The [inspection engine](sentinel/engine.py) applies a shared [rule catalog](sentinel/rules.py). Both entry points emit the same [validated report](sentinel/reports.py). The dashboard keeps the last ten reports in tab memory and stores only the theme preference.

[Design and data flow](docs/architecture.md) · [Run tests and build artifacts](docs/development.md) · [Third-party notices](licenses/README.md)
