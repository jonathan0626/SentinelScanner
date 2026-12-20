// Session state stays in memory. A history entry contains metadata only.
export const statusText = {match: "Matched", review: "Review", clear: "Clear", skipped: "Skipped"};
export const methods = {hash: "SHA-256", bytes: "Byte pattern", text: "Text marker", heuristic: "Heuristic"};
export const pageSize = 8;
export const historyLimit = 10;

export const fileCount = n => n + (n === 1 ? " file" : " files");

export function bytes(size) {
  if (size < 1024) return size + " B";
  const scale = size < 1024 ** 2 ? 1 : 2;
  return (size / 1024 ** scale).toFixed(1).replace(/\.0$/, "") + (scale === 1 ? " KiB" : " MiB");
}

export function dateLabel(report) {
  return new Date(report.created_at).toLocaleString("en-US", {
    month: "short", day: "numeric", hour: "numeric", minute: "2-digit", second: "2-digit",
  });
}

export const newFilters = () => ({query: "", status: "all", sort: "", direction: 1, page: 0});
const priority = {match: 0, review: 1, skipped: 2, clear: 3};
const collator = new Intl.Collator("en", {numeric: true, sensitivity: "base"});

function compare(a, b, column) {
  if (column === "size") return a.size - b.size;
  if (column === "status") return priority[a.status] - priority[b.status];
  if (column === "name") return collator.compare(a.name, b.name);
  return 0;
}

export function selectResults(report, filters) {
  const query = filters.query.trim().toLowerCase();
  const matches = report.results.map((file, index) => ({file, index})).filter(({file}) => {
    if (filters.status !== "all" && filters.status !== file.status) return false;
    if (!query) return true;
    return [file.name, file.sha256, file.kind, ...file.findings.flatMap(hit =>
      [hit.rule_id, hit.title, methods[hit.method]]
    )].some(value => value?.toLowerCase().includes(query));
  });
  matches.sort((a, b) => filters.direction * compare(a.file, b.file, filters.sort));
  const total = matches.length;
  const pages = Math.ceil(total / pageSize);
  const page = Math.min(filters.page, Math.max(0, pages - 1));
  const start = page * pageSize;
  return {total, page, pages, rows: matches.slice(start, start + pageSize)};
}

export function selectRules(rules, method, input) {
  const query = input.trim().toLowerCase();
  return rules.filter(rule => (method === "all" || rule.method === method) &&
    [rule.id, rule.title, rule.description, methods[rule.method]].some(value =>
      value.toLowerCase().includes(query)));
}
