// Only leaf names and selected bytes cross the loopback connection.
const MiB = 1024 ** 2;

async function request(path, body) {
  const options = body ? {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify(body),
  } : {};
  let res;
  try {
    res = await fetch(path, {...options, credentials: "omit", signal: AbortSignal.timeout(30000)});
  } catch {
    throw new Error("Cannot reach the local scanner. Check that Sentinel is running and try again.");
  }
  if (!res.ok) {
    const {error} = await res.json().catch(() => ({}));
    throw new Error(error || "The scanner could not complete this request.");
  }
  return res;
}

export async function getRules() {
  return (await (await request("/api/rules")).json()).rules;
}

export async function sample() {
  return (await request("/api/demo")).json();
}

function encode(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result.slice(reader.result.indexOf(",") + 1));
    reader.onerror = () => reject(new Error("Could not read a selected file. Check its permissions."));
    reader.readAsDataURL(file);
  });
}

export async function scan(files, update) {
  if (!files.length) throw new Error("No readable files were selected.");
  if (files.length > 50) throw new Error("Choose up to 50 files per scan. Use the CLI for larger folders.");
  if (files.some(file => file.size > 8 * MiB)) throw new Error("One or more files exceed the 8 MiB limit.");
  if (files.reduce((total, f) => total + f.size, 0) > 20 * MiB) {
    throw new Error("Choose a smaller batch. The total limit is 20 MiB.");
  }
  const payload = [];
  for (const file of files) {
    update("Reading file " + (payload.length + 1) + " of " + files.length);
    payload.push({name: file.name, data: await encode(file)});
  }
  update("Checking signatures and file properties…");
  return (await request("/api/scan", {files: payload})).json();
}

export async function download(report, format) {
  const response = await request("/api/export?format=" + format, report);
  const link = document.createElement("a");
  const url = URL.createObjectURL(await response.blob());
  link.download = "sentinel-" + report.id + "." + (format === "text" ? "txt" : format);
  link.href = url;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 20000);
}
