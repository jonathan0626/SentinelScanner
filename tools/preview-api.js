// This adapter replaces the HTTP client in the portable HTML demo.
const sampleData = JSON.parse(document.getElementById("sample-data").textContent);

export const getRules = () => sampleData.rules;
export const sample = () => sampleData.report;

export function download(report, format) {
  const link = document.createElement("a");
  const file = sampleData.exports[format];
  link.download = "sentinel-" + report.id + "." + file.extension;
  link.href = file.url;
  document.body.append(link);
  link.click();
  link.remove();
}

export function setupPreview(showExample) {
  const byAction = name => document.querySelector('[data-action="' + name + '"]');
  const replace = (name, text, action) => {
    const button = byAction(name);
    button.removeAttribute("data-action");
    button.lastChild.textContent = text;
    button.onclick = action;
    return button;
  };

  document.querySelector('[data-view="history"]').hidden = true;
  document.getElementById("scanner-title").textContent = "Sample explorer";
  document.querySelector(".hero-content p").textContent =
    "Inspect 24 synthetic files and trace each finding.";
  const first = replace("files", "View evidence", showExample);
  first.querySelector("i").dataset.i = "ScanSearch";
  const rules = replace("folder", "Rule library", () => { location.hash = "rules"; });
  rules.querySelector("i").dataset.i = "BookOpen";
  byAction("demo").hidden = true;
  const label = replace("privacy", "Offline demo", () => byAction("help").click());
  label.setAttribute("aria-label", "Offline demo. Read the scanner guide");

  // A dropped file must never replace the preview or reach a reader.
  for (const name of ["dragover", "drop"]) {
    window.addEventListener(name, event => event.preventDefault());
  }
}
