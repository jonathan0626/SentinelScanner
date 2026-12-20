# Development

Run commands from the repository root. Python 3.11+ is sufficient for the scanner, tests and both builds. Node.js 22+ runs the additional UI tests. There are no runtime package installs.

## Verify

```sh
python -m unittest discover -s tests -v
node --test tests/ui.test.mjs
```

The Python suite uses synthetic buffers, temporary directories and a server on an ephemeral loopback port. Platform-specific tests may skip when symbolic links or POSIX pipes are unavailable. The JavaScript suite covers selection, ordering, pagination, escaping and rendering. The [CI workflow](../.github/workflows/test.yml) runs both suites on Linux and Windows.

## Build

```sh
python -m tools.build
python dist/sentinel.pyz demo
python -m tools.preview
```

- `dist/sentinel.pyz` contains the CLI, local server, bundled dashboard and license notices. Run `python dist/sentinel.pyz serve` to start it.
- `dist/preview.html` is an independent walkthrough. Open it offline in a browser with ES module and import map support. It includes a real generated sample report, its three exports and the rule library. Report IDs and timestamps vary by build.

After changing live assets, restart the service. It loads the resources at startup. If the default port is occupied, run `python -m sentinel serve --port 8877` and open [127.0.0.1:8877](http://127.0.0.1:8877/).

## CLI behavior

| Exit | Meaning |
| ---: | --- |
| 0 | Completed, including findings if no threshold was set |
| 1 | No items or at least one skipped input |
| 2 | Usage error, batch limit or output failure |
| 3 | The requested finding threshold was reached |
| 130 | Interrupted |

`--fail-on match` triggers on direct matches. `--fail-on review` includes both direct matches and review flags. Incomplete scans take precedence. The CLI bounds traversal at 4,096 directory entries including roots and depth 64. A batch limit stops processing before writing a partial report.

## Check an interface change

1. Launch the dashboard. Verify the sample shows four matched files, three for review and seventeen clear.
2. Open `atlas-sync.bin`, follow `BYTE-001` and return to the scanner. Search for `TEXT-001` and confirm the same file appears.
3. Filter to Review. Export JSON and verify the full report still contains all 24 rows.
4. Try a small folder of harmless documents. Remove the scan from History and reload. Check the dashboard and offline demo at narrow widths and in dark mode.
