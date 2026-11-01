// Applies the saved (or system) theme before first paint. A separate file so
// the page's Content-Security-Policy can forbid inline scripts.
try {
  const saved = localStorage.getItem("witness.theme");
  document.documentElement.dataset.theme = saved || (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");
} catch {
  document.documentElement.dataset.theme = "dark";
}
