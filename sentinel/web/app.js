import * as api from "./api.js";
import {icon} from "./icons.js";
import {newFilters, selectRules, ScanHistory, dateLabel, fileCount} from "./model.js";
import * as view from "./views.js";

const $ = id => document.getElementById(id);
const act = name => document.querySelector(`[data-action="${name}"]`);
const nav = [...document.querySelectorAll("nav a")];
const preview = "setupPreview" in api;
const scans = new ScanHistory();
const state = {report: null, rules: [], filters: newFilters()};
let toastTimer;
let selectedHash;

function notify(message) {
  const notice = $("notice");
  clearTimeout(toastTimer);
  notice.textContent = message;
  notice.hidden = false;
  toastTimer = setTimeout(() => { notice.hidden = true; }, 3500);
}

function openDialog(title, html) {
  $("dialog-title").textContent = title;
  $("dialog-body").innerHTML = html;
  $("dialog").showModal();
  $("dialog").scrollTop = 0;
}

function showTheme() {
  const dark = document.documentElement.dataset.theme === "dark";
  $("theme").innerHTML = icon(dark ? "Sun" : "Moon", 19);
  $("theme").title = dark ? "Switch to light mode" : "Switch to dark mode";
  $("theme").setAttribute("aria-label", $("theme").title);
}

function route() {
  const requested = location.hash.slice(1);
  const current = nav.some(link => !link.hidden && link.dataset.view === requested) ? requested : "scanner";
  for (const link of nav) {
    const active = link.dataset.view === current;
    $(link.dataset.view).hidden = !active;
    if (active) {
      link.setAttribute("aria-current", "page");
      document.title = "Sentinel · " + link.textContent.trim();
    } else link.removeAttribute("aria-current");
  }
  closeMenu();
  if ($("dialog").open) $("dialog").close();
  if (current === "history") drawHistory();
  if (current === "rules") drawRules();
  if (requested === "main") $("main").focus();
  window.scrollTo(0, 0);
}

function drawHistory() {
  $("sessions").innerHTML = view.sessions(scans.reports);
  showActivity();
}

function drawRules() {
  $("catalog").innerHTML = state.rules.length
    ? view.catalog(selectRules(state.rules, $("method").value, $("rule-query").value))
    : '<p class="empty">Run a sample scan to load the rule library.</p>';
}

function drawResults() {
  if (!state.report) return;
  $("results").innerHTML = view.table(state.report, state.filters);
  $("summary").innerHTML = view.summary(state.report, state.filters.status, state.rules.length);
}

function display(report) {
  state.report = report;
  state.filters = newFilters();
  $("query").value = "";
  $("filter").value = "all";
  $("workspace").hidden = !report;
  $("job").replaceChildren();
  if (!report) {
    $("results").replaceChildren();
    $("summary").replaceChildren();
    $("source").replaceChildren();
    status("Choose files or run a sample to see results.");
    return;
  }
  const sample = report.source === "demo";
  $("source").className = "tag " + (sample ? "demo" : "real");
  $("source").textContent = sample ? "Sample scan" : "Local files";
  $("source").title = dateLabel(report);
  drawResults();
}

function status(text, type = "info") {
  const job = $("job");
  job.className = type;
  job.textContent = text;
}

function showActivity() {
  const on = scans.busy;
  act("clear-history").disabled = !scans.reports.length && !on;
  for (const button of document.querySelectorAll(".hero button")) button.disabled = on;
  $("drop-zone").setAttribute("aria-busy", String(on));
}

async function run(files = null, initial = false) {
  const signal = scans.begin();
  if (!signal) return;
  showActivity();
  status(files ? "Preparing files…" : "Checking sample files…", "progress");
  let rules, report;
  try {
    [rules, report] = await Promise.all([
      state.rules.length ? state.rules : api.getRules(signal),
      files ? api.scan(files, message => status(message, "progress"), signal) : api.sample(signal),
    ]);
  } catch (err) {
    if (!scans.finish(signal)) return;
    showActivity();
    status(err.message + (state.report ? " Previous results are still shown." : ""), "error");
    return;
  }
  if (!scans.finish(signal, report)) return;
  state.rules = rules;
  display(report);
  drawHistory();
  drawRules();
  if (!initial) {
    notify(`Scan complete · ${fileCount(report.summary.total)} inspected`);
    if (!$("scanner").hidden && window.innerWidth < 700) {
      $("workspace").scrollIntoView({block: "start"});
    }
  }
}

function filter(status) {
  state.filters.status = status;
  state.filters.page = 0;
  $("filter").value = status;
  drawResults();
}

function closeMenu() {
  $("export-options").hidden = true;
  $("export-button").setAttribute("aria-expanded", "false");
}

async function exportReport(format) {
  closeMenu();
  $("export-button").disabled = true;
  try {
    await api.download(state.report, format);
    notify("Report download started");
  } catch (err) {
    notify(err.message);
  } finally {
    $("export-button").disabled = false;
    $("export-button").focus();
  }
}

function forget(id) {
  scans.reports = scans.reports.filter(report => report.id !== id);
  if (state.report?.id === id) display(scans.reports[0] || null);
  drawHistory();
  notify("Report removed");
}

const actions = {
  files: () => $("file-input").click(),
  folder: () => $("folder-input").click(),
  demo: () => run(),
  privacy: () => openDialog("Local processing", view.privacy),
  help: () => openDialog("How to read results", view.help()),
  close: () => $("dialog").close(),
  reset: () => {
    display(state.report);
    $("query").focus();
  },
  "reset-rules": () => {
    $("rule-query").value = "";
    $("method").value = "all";
    drawRules();
    $("rule-query").focus();
  },
  theme: () => {
    const theme = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem("sentinel.theme", theme); } catch { /* optional */ }
    showTheme();
  },
  "export-menu": () => {
    const open = $("export-options").hidden;
    $("export-options").hidden = !open;
    $("export-button").setAttribute("aria-expanded", String(open));
    if (open) $("export-options").querySelector("button").focus();
  },
  copy: async () => {
    const button = act("copy");
    try {
      await navigator.clipboard.writeText(selectedHash);
      button.innerHTML = icon("Check", 15) + "Copied";
    } catch {
      button.textContent = "Select the hash to copy";
    }
  },
  "clear-history": () => openDialog("Clear scan history?",
    '<p>This removes all reports from this tab and discards any scan in progress. Downloaded reports stay on disk.</p>' +
    '<div class="actions"><button class="secondary" data-action="close">Cancel</button>' +
    '<button class="danger" data-action="confirm-clear">Clear history</button></div>'),
  "confirm-clear": () => {
    scans.clear();
    display(null);
    drawHistory();
    $("dialog").close();
    notify("Scan history cleared");
  },
};

document.addEventListener("click", event => {
  const target = event.target;
  if (!target.closest(".export-wrap")) closeMenu();
  const data = target.closest("button")?.dataset || {};
  if (data.action) return actions[data.action]();
  if (data.export) return exportReport(data.export);
  if (data.remove) return forget(data.remove);
  if (data.rule) {
    $("method").value = "all";
    $("rule-query").value = data.rule;
    location.hash = "rules";
    return;
  }
  if (data.open) {
    display(scans.reports.find(report => report.id === data.open));
    location.hash = "scanner";
    return;
  }
  if (data.sort) {
    const f = state.filters;
    f.direction = f.sort === data.sort ? -f.direction : 1;
    f.sort = data.sort;
    f.page = 0;
    drawResults();
    document.querySelector(`[data-sort="${data.sort}"]`).focus({preventScroll:true});
  }
  if (data.page) {
    state.filters.page += Number(data.page);
    drawResults();
    if (event.detail === 0) $("results").querySelector("[data-file]")?.focus();
    else document.querySelector(".listing").scrollIntoView({block: "start"});
  }
  if (data.status) {
    filter(data.status === state.filters.status ? "all" : data.status);
    document.querySelector(`[data-status="${data.status}"]`).focus({preventScroll:true});
  }
  const row = target.closest("[data-index]");
  if (row) {
    const file = state.report.results[Number(row.dataset.index)];
    selectedHash = file.sha256;
    openDialog("File details", view.details(file, state.report.source === "demo"));
  }
});

$("dialog").addEventListener("click", event => {
  if (event.target !== $("dialog")) return;
  const r = $("dialog").getBoundingClientRect();
  if (event.clientX < r.left || event.clientX > r.right ||
      event.clientY < r.top || event.clientY > r.bottom) $("dialog").close();
});
$("dialog").addEventListener("close", () => {
  selectedHash = null;
  $("dialog-body").replaceChildren();
});
document.addEventListener("keydown", event => {
  if (event.key === "Escape" && !$("export-options").hidden) {
    closeMenu();
    $("export-button").focus();
  }
});
document.addEventListener("focusin", event => {
  if (!event.target.closest(".export-wrap")) closeMenu();
});

$("query").addEventListener("input", event => {
  state.filters.query = event.target.value;
  state.filters.page = 0;
  drawResults();
});
$("filter").addEventListener("change", event => filter(event.target.value));
$("rule-query").addEventListener("input", drawRules);
$("method").addEventListener("change", drawRules);

function bindFileInputs() {
  for (const input of [$("file-input"), $("folder-input")]) {
    input.addEventListener("change", () => {
      const files = Array.from(input.files);
      input.value = "";
      if (files.length) run(files);
    });
  }
  if (!("webkitdirectory" in $("folder-input"))) act("folder").hidden = true;

  const zone = $("drop-zone");
  const hint = document.querySelector(".drop-hint");
  window.addEventListener("dragover", event => {
    if (!event.dataTransfer.types.includes("Files")) return;
    event.preventDefault();
    const enabled = !scans.busy && zone.contains(event.target);
    event.dataTransfer.dropEffect = enabled ? "copy" : "none";
    hint.hidden = !enabled;
  });
  window.addEventListener("dragleave", event => {
    if (!event.relatedTarget || !zone.contains(event.relatedTarget)) hint.hidden = true;
  });
  window.addEventListener("drop", event => {
    event.preventDefault();
    hint.hidden = true;
    if (scans.busy || !zone.contains(event.target)) return;
    if (Array.from(event.dataTransfer.items).some(item => item.webkitGetAsEntry?.()?.isDirectory)) {
      status("Use Select folder to scan a directory.", "error");
      return;
    }
    const files = Array.from(event.dataTransfer.files);
    if (files.length) run(files);
  });
}

if (preview) {
  api.setupPreview(() => {
    if (!state.report) return;
    display(state.report);
    document.querySelector("[data-file]")?.click();
  });
} else {
  bindFileInputs();
}

document.querySelectorAll("[data-i]").forEach(el => {
  el.outerHTML = icon(el.dataset.i);
});
const compact = window.matchMedia("(max-width: 397px)");
function searchHint() {
  $("query").placeholder = compact.matches ? "Search" : "Search files or rules";
}
compact.addEventListener("change", searchHint);
searchHint();
window.addEventListener("hashchange", route);
showTheme();
route();
run(null, true);
