import {icon} from "./icons.js";
import {bytes, dateLabel, fileCount, methods, pageSize, selectResults, statusText} from "./model.js";

// File names are untrusted, even when the operator selected them.
const entities = {"&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#39;"};
const escape = value => String(value).replace(/[&<>"']/g, c => entities[c]);
const fileKinds = {
  Binary: ["FileDigit", "purple"], JSON: ["Braces", "orange"],
  Markdown: ["FileText", "blue"], CSV: ["FileSpreadsheet", "green"],
  ZIP: ["FileArchive", "orange"], PNG: ["FileImage", "green"], JPEG: ["FileImage", "green"],
  GIF: ["FileImage", "green"], TOML: ["FileCode", "purple"], Log: ["FileText", "slate"],
};
const methodIcon = {hash:"Fingerprint", bytes:"Binary", text:"TextSearch", heuristic:"ScanSearch"};
const statusIcons = {match:"CircleX", review:"TriangleAlert", clear:"CircleCheck", skipped:"CircleMinus"};

function fileIcon(kind) {
  const [name, tone] = fileKinds[kind] || ["FileText", "blue"];
  return `<span class="type-icon ${tone}">${icon(name, 18)}</span>`;
}
function badge(status) {
  return `<span class="badge ${status}">${icon(statusIcons[status],14)}${statusText[status]}</span>`;
}
function empty(title, hint, action = "") {
  return `<div class="empty">${icon("FolderSearch", 30)}<h3>${title}</h3><p>${hint}</p>${action}</div>`;
}
function sortable(key, title, filters) {
  const active = filters.sort === key;
  const current = active ? (filters.direction > 0 ? "ascending" : "descending") : "none";
  const glyph = active ? (filters.direction > 0 ? "ArrowUp" : "ArrowDown") : "ArrowUpDown";
  return `<th scope="col" class="col-${key}" aria-sort="${current}">
    <button data-sort="${key}">${title}${icon(glyph, 13)}</button>
  </th>`;
}
function resultRow({file, index}) {
  const [hit, ...more] = file.findings;
  const evidence = hit ? escape(hit.title) : (file.status === "skipped" ? "Skipped" : "—");
  return `<tr data-index="${index}">
    <td><button class="filename" data-file="${index}" title="${escape(file.name)}">
      ${fileIcon(file.kind)}<bdi dir="ltr">${escape(file.name)}</bdi></button></td>
    <td class="col-size">${bytes(file.size)}</td>
    <td>${badge(file.status)}</td>
    <td class="col-rule"><span class="rule-hint">${evidence}${more.length
      ? `<small>+${more.length}</small>` : ""}</span></td>
    <td>${icon("ChevronRight",16)}</td>
  </tr>`;
}

export function table(report, filters) {
  const {total, page, pages, rows} = selectResults(report, filters);
  if (!total) return empty("No matching files", "Try another name, rule or status.",
    '<button class="secondary" data-action="reset">Reset filters</button>');
  const begin = page * pageSize + 1;
  return `<table aria-label="Scanned files">
    <thead><tr>${sortable("name", "File name", filters)}${sortable("size", "Size", filters)}
      ${sortable("status", "Status", filters)}
      <th scope="col" class="col-rule">Finding</th><th aria-label="Details"></th>
    </tr></thead>
    <tbody>${rows.map(resultRow).join("")}</tbody>
  </table>
  <div class="pagination">
    <span aria-live="polite">${begin}–${begin + rows.length - 1} of ${fileCount(total)}</span>
    <div><button class="square" data-page="-1" aria-label="Previous page" ${!page?"disabled":""}>${icon("ChevronLeft",16)}</button>
    <span>${page + 1} / ${pages}</span>
    <button class="square" data-page="1" aria-label="Next page" ${page >= pages-1?"disabled":""}>${icon("ChevronRight",16)}</button></div>
  </div>`;
}

function ring(summary, keys) {
  let offset = 0;
  const arcs = keys.map(key => {
    const length = summary.total ? 100 * summary[key] / summary.total : 0;
    const gap = length === 100 ? 0 : Math.min(1, length * 0.24);
    const stroke = `<circle class="${key}" cx="75" cy="75" r="63" fill="none" pathLength="100"
      stroke="currentColor" stroke-width="15" stroke-dasharray="${length-gap} ${100-length+gap}"
      stroke-dashoffset="${-offset-gap/2}"/>`;
    offset += length;
    return length ? stroke : "";
  });
  return `<div class="ring"><svg aria-hidden="true" viewBox="0 0 150 150">${arcs.join("")}</svg>
    <strong>${summary.total}</strong><span>${summary.total === 1 ? "File" : "Total files"}</span></div>`;
}

export function summary(report, filter, count) {
  const s = report.summary;
  const keys = ["match","review","clear"];
  if (s.skipped) keys.push("skipped");
  const rows = keys.map(key => `<button data-status="${key}" aria-pressed="${filter===key}" class="legend-row">
    <i class="dot ${key}"></i><span>${statusText[key]}</span><strong>${s[key]}</strong>
    <span class="share">${s.total ? Number((s[key]*100/s.total).toFixed(1)) : 0}%</span></button>`).join("");
  const hits = report.results.reduce((n,r)=>n+r.findings.length,0);
  return `<section class="card stats">
    <div class="summary-title"><h3>Scan summary</h3>
      <button class="square" data-action="help" aria-label="Understand results">${icon("Info",16)}</button></div>
    <div class="distribution">${ring(s,keys)}<div class="legend">${rows}</div></div>
    <dl class="metrics">
      <div><dt>${icon("HardDrive",16)}Total size</dt><dd>${bytes(s.bytes)}</dd></div>
      <div><dt>${icon("ScanLine",16)}Findings</dt><dd>${hits}</dd></div>
      <div><dt>${icon("BookOpen",16)}Rules checked</dt><dd>${count}</dd></div>
    </dl>
    <a class="library-link" href="#rules">View rule library ${icon("ArrowRight",16)}</a>
  </section>`;
}

// Each marker shows the first hit for one rule, relative to the file length.
function locationBar(offset, size) {
  if (offset === null || !size) return "";
  const x = 100 * offset / Math.max(1, size - 1);
  return `<svg class="location" aria-hidden="true">
    <line x1="1%" x2="99%" y1="6" y2="6"/>
    <rect x="${x * 0.98 + 1}%" y="0" width="4" height="12" rx="2" transform="translate(-2 0)"/>
  </svg>`;
}

export function details(file, demo) {
  const digest = file.sha256 ? `<div class="digest"><strong>SHA-256</strong>
      <button data-action="copy">${icon("Copy",15)}Copy</button></div>
      <code class="hash">${file.sha256}</code>` : "";
  const evidence = file.findings.map(f =>
    `<article class="finding"><div class="finding-title"><h3>${escape(f.title)}</h3>
      <button class="rule-link" data-rule="${escape(f.rule_id)}" aria-label="View rule ${escape(f.rule_id)}">
        <code>${escape(f.rule_id)}</code>${icon("ArrowUpRight",13)}
      </button></div>
    <p>${escape(f.detail)}</p>
    <div class="finding-meta">${methods[f.method]} <span>·</span> ${f.severity} priority
      ${f.offset !== null ? `<span>·</span>Offset ${f.offset.toLocaleString("en-US")}` : ""}</div>
    ${locationBar(f.offset, file.size)}</article>`
  ).join("");
  return `<div class="detail-heading">${fileIcon(file.kind)}
    <div><h3><bdi dir="ltr">${escape(file.name)}</bdi></h3>
    <p>${escape(file.kind)} · ${bytes(file.size)}${demo?" · Sample file":""}</p></div>${badge(file.status)}</div>
    ${digest}<h3 class="minor">Evidence</h3>
    ${evidence || `<p>${escape(file.reason || "No built-in rules matched. A clear result cannot establish that a file is safe.")}</p>`}
    ${evidence ? '<p class="fine">A marker shows where a check triggered in the file. Select a rule ID to see what it checks.</p>' : ""}`;
}

export function catalog(rules) {
  if (!rules.length) return empty("No matching rules","Use another keyword or method.",
    '<button class="secondary" data-action="reset-rules">Reset filters</button>');
  return `<ul class="rule-list">${rules.map(rule=>`<li>
    <span class="type-icon purple">${icon(methodIcon[rule.method],20)}</span>
    <div><div class="finding-title"><h3>${escape(rule.title)}</h3><code>${rule.id}</code></div>
    <p>${escape(rule.description)}</p>
    <small>${methods[rule.method]} · ${rule.severity} priority</small></div>
    <span class="tag">${rule.synthetic?"Synthetic":"File property"}</span>
  </li>`).join("")}</ul>`;
}

export function sessions(history) {
  if (!history.length) return empty("No saved scans in this tab","Choose files or run a sample to start.",
    '<a href="#scanner" class="secondary">Back to scanner</a>');
  return `<ul class="sessions">${history.map(report=>`<li>
    <button data-open="${report.id}">
      <span class="type-icon purple">${icon("ClipboardList",20)}</span>
      <span><strong>${report.source==="demo"?"Sample scan":"Local files"}</strong>
      <small>${dateLabel(report)} · ${fileCount(report.summary.total)} · ${bytes(report.summary.bytes)}</small></span>
      <span class="history-counts">${report.summary.match} matched · ${report.summary.review} review</span>
      ${icon("ChevronRight",18)}
    </button>
    <button data-remove="${report.id}" aria-label="Remove scan from ${dateLabel(report)}" class="square">${icon("Trash2",16)}</button>
  </li>`).join("")}</ul>`;
}

export function help() {
  return `<p>Sentinel is an educational tool for static inspection. It reads bytes without running files or unpacking archives.</p>
    <div class="glossary">
      <div>${badge("match")}<p>A synthetic reference matched the file’s fingerprint, bytes or text. These five signatures exercise the scanner with harmless markers.</p></div>
      <div>${badge("review")}<p>A file property merits a closer look, such as a misleading extension. A signature match takes priority over a review flag.</p></div>
      <div>${badge("clear")}<p>No rule triggered. Keep your usual security controls in place.</p></div>
      <div>${badge("skipped")}<p>An item could not be inspected. See the reason in its details.</p></div>
    </div>
    <p>The sample uses 24 generated files. In a local scan, choose up to 50 files, 8 MiB each and 20 MiB combined. Use the CLI for larger folders.</p>`;
}

export const privacy = `<p>The dashboard sends selected files to a Python process on this computer over the loopback interface. It does not use cloud scanning or analytics.</p>
  <h3 class="minor">What stays in this tab</h3>
  <p>Up to 10 reports are held in memory. These include file names and fingerprints, but no contents or folder paths. Refresh or close the tab to discard the reports.</p>
  <h3 class="minor">Before you share</h3>
  <p>Downloaded reports contain file names, hashes and findings. Review them before sharing. Only the color theme is saved in browser storage.</p>`;
