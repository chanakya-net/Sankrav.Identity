(function () {
  "use strict";
  const root = document.documentElement;
  const choices = document.getElementById("appearance");
  const modes = choices.querySelectorAll("[data-mode]");
  const palettes = choices.querySelectorAll("[data-swatch]");
  const modeKey = "intelibill.theme.v1";
  const paletteKey = "intelibill.identity-account.palette.v1";
  const system = window.matchMedia?.("(prefers-color-scheme: dark)");
  let mode = read(modeKey);
  let palette = read(paletteKey);

  function read(key) {
    try { return localStorage.getItem(key); } catch { return null; }
  }

  function write(key, value) {
    try { localStorage.setItem(key, value); } catch { /* The open page can still change appearance. */ }
  }

  function apply() {
    if (!["dark", "light", "system"].includes(mode)) mode = "system";
    if (!Array.from(palettes).some(item => item.dataset.swatch === palette)) palette = "ib-default";
    const resolved = mode === "system" ? (system?.matches ? "dark" : "light") : mode;
    root.dataset.theme = resolved;
    root.dataset.palette = palette;
    root.classList.toggle("dark", resolved === "dark");
    root.style.colorScheme = resolved;
    const canvas = getComputedStyle(root).getPropertyValue("--ib-bg").trim();
    root.style.setProperty("--ib-startup-canvas", canvas);
    document.querySelector('meta[name="theme-color"]').content = canvas;
    modes.forEach(item => item.setAttribute("aria-pressed", String(mode === item.dataset.mode)));
    palettes.forEach(item => {
      const selected = palette === item.dataset.swatch;
      item.setAttribute("aria-pressed", String(selected));
      if (selected) document.getElementById("palette-label").textContent = item.title;
    });
  }

  modes.forEach(item => item.addEventListener("click", () => {
    mode = item.dataset.mode;
    write(modeKey, mode);
    apply();
  }));
  palettes.forEach(item => item.addEventListener("click", () => {
    palette = item.dataset.swatch;
    write(paletteKey, palette);
    apply();
  }));
  system?.addEventListener("change", apply);
  window.addEventListener("storage", event => {
    if (event.key === modeKey || event.key === null) mode = read(modeKey);
    if (event.key === paletteKey || event.key === null) palette = read(paletteKey);
    apply();
  });
  if (choices instanceof HTMLDetailsElement) {
    document.addEventListener("click", event => {
      if (!choices.contains(event.target)) choices.open = false;
    });
    document.addEventListener("focusin", event => {
      if (!choices.contains(event.target)) choices.open = false;
    });
    choices.addEventListener("keydown", event => {
      if (event.key === "Escape" && choices.open) {
        choices.open = false;
        choices.querySelector("summary").focus();
      }
    });
  }
  apply();
  choices.hidden = false;
})();
