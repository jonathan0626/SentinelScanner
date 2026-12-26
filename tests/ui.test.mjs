import assert from "node:assert/strict";
import {test} from "node:test";
import {getRules, scan} from "../sentinel/web/api.js";
import {bytes, methods, newFilters, pageSize, ScanHistory, selectResults, selectRules} from "../sentinel/web/model.js";
import {catalog, details, sessions, summary, table} from "../sentinel/web/views.js";

const marker = {
  rule_id: "BYTE-001", title: "Atlas marker", method: "bytes", severity: "high",
  detail: "Reference found at the start.", offset: 0,
};
const label = {
  rule_id: "TEXT-001", title: "Orchid label", method: "text", severity: "medium",
  detail: "The label matches the sample.", offset: 1200,
};
const review = {
  rule_id: "NAME-001", title: "Unusual suffix", method: "heuristic", severity: "low",
  detail: "Check the file name.", offset: null,
};

const report = {
  id: "a9fa87f34d07", created_at: "2026-03-05T08:00:00Z", source: "files",
  summary: {total: 5, match: 1, review: 1, clear: 2, skipped: 1, bytes: 4096},
  results: [
    {name: "task-10.bin", size: 1024, kind: "Binary", status: "clear", sha256: "a".repeat(64), findings: []},
    {name: "Task-2.bin", size: 2000, kind: "Binary", status: "match", sha256: "bc".repeat(32), findings: [marker, label]},
    {name: "task-1.bin", size: 48, kind: "Binary", status: "review", sha256: "d".repeat(64), findings: [review]},
    {name: "task-3.bin", size: 1024, kind: "Unknown", status: "skipped", sha256: null, findings: [], reason: "File unavailable"},
    {name: "draft.md", size: 0, kind: "Markdown", status: "clear", sha256: "e".repeat(64), findings: []},
  ],
};

function indices(filters) {
  return selectResults(report, {...newFilters(), ...filters}).rows.map(row => row.index);
}

test("sizes use binary units at their exact boundaries", () => {
  assert.deepEqual([0, 1023, 1024, 1536, 1024 ** 2].map(bytes),
    ["0 B", "1023 B", "1 KiB", "1.5 KiB", "1 MiB"]);
});

test("sorts by natural names, numeric size and status priority without reordering the report", () => {
  const before = structuredClone(report);
  assert.deepEqual(indices({sort: "name"}), [4, 2, 1, 3, 0]);
  assert.deepEqual(indices({sort: "size", direction: -1}), [1, 0, 3, 2, 4]);
  assert.deepEqual(indices({sort: "status"}), [1, 2, 3, 0, 4]);
  assert.deepEqual(indices({}), [0, 1, 2, 3, 4]);
  assert.deepEqual(report, before);
});

test("search spans file metadata and all findings, including secondary matches", () => {
  for (const query of [" Task-2 ", "BCBCBC", "text-001", "ORCHID", methods.text]) {
    assert.deepEqual(indices({query}), [1], query);
  }
  assert.deepEqual(indices({query: "markDOWN"}), [4]);
  assert.deepEqual(indices({query: "task", status: "clear"}), [0]);
  assert.deepEqual(indices({query: "task", status: "skipped"}), [3]);
  assert.deepEqual(indices({query: "orchid", status: "review"}), []);
});

test("search covers evidence and skipped reasons without bypassing status filters", () => {
  assert.deepEqual(indices({query: "LABEL MATCHES"}), [1]);
  assert.deepEqual(indices({query: "label matches", status: "clear"}), []);
  assert.deepEqual(indices({query: "unavailable", status: "skipped"}), [3]);
  assert.deepEqual(indices({query: "unavailable", status: "review"}), []);
});

test("equivalent Unicode forms find both original records and their rules", () => {
  const names = ["café.txt", "cafe\u0301.txt"];
  const results = names.map(name => ({...report.results[0], name}));
  const filters = {...newFilters(), query: "CAFÉ"};
  const selected = selectResults({results}, filters);
  assert.deepEqual(selected.rows.map(row => row.index), [0, 1]);
  assert.deepEqual(selected.rows.map(row => row.file.name), names);
  const rule = {id: "TEXT-002", title: "café", method: "text", description: "label"};
  assert.deepEqual(selectRules([rule], "text", "CAFE\u0301"), [rule]);
});

test("the second page links duplicate names to their original files after filtering and sorting", () => {
  const results = [report.results[1], report.results[4]];
  for (let i = 0; i < pageSize + 2; i++) {
    results.push({...report.results[0], size: i, sha256: i.toString(16).padStart(64, "0")});
  }
  const filters = {...newFilters(), query: "task", status: "clear", sort: "size", direction: -1, page: 1};
  const {page, pages, total, rows} = selectResults({results}, filters);
  assert.deepEqual([page, pages, total], [1, 2, pageSize + 2]);
  assert.deepEqual(rows.map(row => row.index), [3, 2]);
  for (const {file, index} of rows) assert.equal(file, results[index]);

  const html = table({results}, filters);
  const links = Array.from(html.matchAll(/data-index="(\d+)"/g), match => Number(match[1]));
  assert.deepEqual(links, [3, 2]);
  assert.match(html, /aria-sort="descending"/);
  assert.ok(details(results[links[0]], false).includes(results[3].sha256));
});

test("a narrower filter clamps stale pages and an empty search offers a reset", () => {
  const filters = {...newFilters(), page: 7, status: "review"};
  assert.equal(selectResults(report, filters).page, 0);
  filters.query = "missing";
  assert.deepEqual(selectResults(report, filters), {page: 0, pages: 0, total: 0, rows: []});
  const html = table(report, filters);
  assert.match(html, /data-action="reset"/);
  assert.doesNotMatch(html, /data-index=/);
});

test("file names remain escaped in the tooltip, visible row and detail heading", () => {
  const file = {...report.results[0], name: `簽核 "A&B" <draft> '24.txt`};
  const safe = "簽核 &quot;A&amp;B&quot; &lt;draft&gt; &#39;24.txt";
  const row = table({results: [file]}, newFilters());
  assert.ok(row.includes(`title="${safe}"`));
  assert.ok(row.includes(`>${safe}<`));
  assert.ok(details(file, false).includes(`>${safe}<`));
  assert.ok(!row.includes(file.name));
});

test("summary shows full-report shares and counts even when a status is selected", () => {
  const html = summary(report, "clear", 10);
  const buttons = [...html.matchAll(/<button\b([^>]*data-status="(\w+)"[^>]*)>([\s\S]*?)<\/button>/g)];
  assert.deepEqual(buttons.map(([, , status]) => status).sort(), ["clear", "match", "review", "skipped"]);
  for (const [, attrs, status, content] of buttons) {
    const count = report.summary[status];
    assert.ok(attrs.includes(`aria-pressed="${status === "clear"}"`));
    assert.ok(content.includes(`>${count}<`));
    assert.ok(content.includes(`${100 * count / report.summary.total}%`));
  }
  assert.match(html, />4 KiB</);
  assert.match(html, />3</); // Three findings across two files.
  assert.match(html, />10</);
});

test("empty reports omit skipped controls and keep all percentages finite", () => {
  const empty = {total: 0, match: 0, review: 0, clear: 0, skipped: 0, bytes: 0};
  const html = summary({results: [], summary: empty}, "all", 10);
  assert.doesNotMatch(html, /NaN|Infinity|data-status="skipped"/);
  assert.match(html, />0%</);
});

test("details preserve every finding, including byte zero, and distinguish missing offsets", () => {
  const html = details(report.results[1], false);
  const text = html.replace(/<[^>]+>/g, " ");
  for (const hit of [marker, label]) {
    assert.ok(html.includes(hit.rule_id));
    assert.ok(html.includes(hit.detail));
    assert.ok(text.split(/\s+/).includes(hit.offset.toLocaleString("en-US")));
  }
  assert.match(html, /data-action="copy"/);
  assert.doesNotMatch(details(report.results[2], false), /\bnull\b|\bundefined\b/);
});

test("skipped files show the escaped reason and have no digest action", () => {
  const html = details({...report.results[3], reason: "Unavailable <local>"}, false);
  assert.match(html, /Unavailable &lt;local&gt;/);
  assert.doesNotMatch(html, /data-action="copy"|\bnull\b/);
});

test("rule search intersects method with keywords and renders a reset for no results", () => {
  const rules = [marker, label, review].map(hit => ({
    id: hit.rule_id, title: hit.title, method: hit.method, description: hit.detail,
    synthetic: hit.method !== "heuristic", severity: hit.severity,
  }));
  for (const query of ["byte-001", " ATLAS ", "reference", methods.bytes]) {
    assert.deepEqual(selectRules(rules, "all", query), [rules[0]], query);
  }
  assert.deepEqual(selectRules(rules, "heuristic", ""), [rules[2]]);
  const empty = selectRules(rules, "text", "atlas");
  assert.deepEqual(empty, []);
  assert.match(catalog(empty), /data-action="reset-rules"/);
  assert.ok(catalog(rules).includes(label.rule_id));
});

test("session controls use report IDs without exposing file names or digests", () => {
  const html = sessions([report]);
  assert.ok(html.includes(`data-open="${report.id}"`));
  assert.ok(html.includes(`data-remove="${report.id}"`));
  for (const file of report.results) {
    assert.ok(!html.includes(file.name));
    if (file.sha256) assert.ok(!html.includes(file.sha256));
  }
});

test("clearing history cancels the active scan and discards late results", () => {
  const history = new ScanHistory();
  assert.equal(history.busy, false);
  assert.equal(history.finish(history.begin(), report), true);
  const signal = history.begin();
  assert.equal(history.busy, true);
  assert.equal(history.begin(), null);
  history.clear();
  assert.equal(signal.aborted, true);
  assert.equal(history.busy, false);
  assert.equal(history.finish(signal, report), false);
  assert.deepEqual(history.reports, []);
});

test("a stale success or failure cannot finish a newer scan", () => {
  const history = new ScanHistory();
  const old = history.begin();
  history.clear();
  const current = history.begin();
  assert.equal(history.finish(old, report), false);
  assert.equal(history.finish(old), false);
  assert.equal(history.busy, true);
  assert.equal(current.aborted, false);
  const fresh = {...report, id: "new"};
  assert.equal(history.finish(current, fresh), true);
  assert.equal(history.busy, false);
  assert.equal(history.finish(current, fresh), false);
  assert.equal(history.finish(old, report), false);
  assert.deepEqual(history.reports, [fresh]);
});

test("history retains only the ten newest successful scans in reverse order", () => {
  const history = new ScanHistory();
  for (let id = 1; id <= 12; id++) history.finish(history.begin(), {id});
  history.finish(history.begin());
  assert.deepEqual(history.reports.map(entry => entry.id), [12, 11, 10, 9, 8, 7, 6, 5, 4, 3]);
});

// Control exactly when the read ends, without opening a file or contacting a server.
function mockReads(t) {
  const readers = [];
  const original = Object.getOwnPropertyDescriptor(globalThis, "FileReader");
  t.after(() => {
    if (original) Object.defineProperty(globalThis, "FileReader", original);
    else delete globalThis.FileReader;
  });
  globalThis.FileReader = class {
    aborted = false;
    readAsDataURL() { readers.push(this); }
    abort() {
      this.aborted = true;
      this.onabort();
      this.onloadend();
    }
    complete() {
      this.result = "data:text/plain;base64,YQ==";
      this.onload();
      this.onloadend();
    }
  };
  const requests = [];
  t.mock.method(globalThis, "fetch", async path => {
    requests.push(path);
    return {ok: false, json: async () => ({error: "Rule catalog unavailable"})};
  });
  return {readers, requests};
}

test("clear aborts the current file read before the next file or upload", async t => {
  const {readers, requests} = mockReads(t);
  const history = new ScanHistory();
  const signal = history.begin();
  const pending = scan(report.results.slice(0, 2), () => {}, signal);
  assert.equal(readers.length, 1);
  history.clear();
  assert.equal(readers[0].aborted, true);
  await assert.rejects(pending, {name: "AbortError"});
  await assert.rejects(scan(report.results, () => {}, signal), {name: "AbortError"});
  assert.equal(readers.length, 1);
  assert.deepEqual(requests, []);
});

test("clear after the last read still prevents uploading the encoded files", async t => {
  const {readers, requests} = mockReads(t);
  const history = new ScanHistory();
  const pending = scan([report.results[0]], () => {}, history.begin());
  readers[0].complete();
  history.clear();
  await assert.rejects(pending, {name: "AbortError"});
  assert.equal(readers[0].aborted, false);
  assert.deepEqual(requests, []);
});

test("a failed rules request stops its sibling reader and preserves previous results", async t => {
  const {readers, requests} = mockReads(t);
  const history = new ScanHistory();
  history.finish(history.begin(), report);
  const signal = history.begin();
  const reading = scan(report.results, () => {}, signal);
  await assert.rejects(Promise.all([getRules(signal), reading]), /Rule catalog unavailable/);
  assert.equal(history.finish(signal), true);
  assert.equal(readers[0].aborted, true);
  await assert.rejects(reading, {name: "AbortError"});
  assert.deepEqual(requests, ["/api/rules"]);
  assert.deepEqual(history.reports, [report]);
  assert.equal(history.busy, false);
  assert.equal(history.begin().aborted, false);
});
