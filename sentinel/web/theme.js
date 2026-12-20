// Run before first paint. File names, reports and preferences are never combined.
try {
  const theme = localStorage.getItem("sentinel.theme");
  if (theme === "light" || theme === "dark") document.documentElement.dataset.theme = theme;
} catch {
  // Storage can be unavailable in private windows.
}
