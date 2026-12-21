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
  document.getElementById("example").onclick = showExample;
  document.getElementById("library").onclick = () => { location.hash = "rules"; };

  // A dropped file must never replace the preview or reach a reader.
  for (const name of ["dragover", "drop"]) {
    window.addEventListener(name, event => event.preventDefault());
  }
}
