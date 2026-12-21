// Only leaf names and selected bytes cross the loopback connection.
const MiB = 1024 ** 2;

async function request(path, body, signal) {
  signal?.throwIfAborted();
  const options = body ? {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify(body),
  } : {};
  let res;
  try {
    const timeout = AbortSignal.timeout(30000);
    // Older browsers still have the timeout and the history's late-result guard.
    const combined = signal && AbortSignal.any ? AbortSignal.any([signal, timeout]) : timeout;
    res = await fetch(path, {...options, credentials: "omit", signal: combined});
  } catch {
    signal?.throwIfAborted();
    throw new Error("Cannot reach the local scanner. Check that Sentinel is running and try again.");
  }
  if (!res.ok) {
    const {error} = await res.json().catch(() => ({}));
    throw new Error(error || "The scanner could not complete this request.");
  }
  return res;
}

export async function getRules(signal) {
  return (await (await request("/api/rules", null, signal)).json()).rules;
}

export async function sample(signal) {
  return (await request("/api/demo", null, signal)).json();
}

function encode(file, signal) {
  signal?.throwIfAborted();
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result.slice(reader.result.indexOf(",") + 1));
    reader.onerror = () => reject(new Error("Could not read a selected file. Check its permissions."));
    const abort = () => reader.abort();
    reader.onabort = () => reject(signal.reason);
    reader.onloadend = () => signal?.removeEventListener("abort", abort);
    reader.readAsDataURL(file);
    signal?.addEventListener("abort", abort, {once: true});
  });
}

export async function scan(files, update, signal) {
  if (!files.length) throw new Error("No readable files were selected.");
  if (files.length > 50) throw new Error("Choose up to 50 files per scan. Use the CLI for larger folders.");
  if (files.some(file => file.size > 8 * MiB)) throw new Error("One or more files exceed the 8 MiB limit.");
  if (files.reduce((total, f) => total + f.size, 0) > 20 * MiB) {
    throw new Error("Choose a smaller batch. The total limit is 20 MiB.");
  }
  const payload = [];
  for (const file of files) {
    signal?.throwIfAborted();
    update("Reading file " + (payload.length + 1) + " of " + files.length);
    payload.push({name: file.name, data: await encode(file, signal)});
  }
  signal?.throwIfAborted();
  update("Checking signatures and file properties…");
  return (await request("/api/scan", {files: payload}, signal)).json();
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
