(function () {
  // Keep these canvases in sync with tokens.css and IbThemeService. The entry document
  // needs them before the global stylesheet and Angular are available.
  const canvases = {
    'ib-default': { light: '#f7f7f5', dark: '#0f1115' },
    'indigo-ink': { light: '#f1f2f7', dark: '#1a1b29' },
    cobalt: { light: '#edf2fc', dark: '#10192b' },
    graphite: { light: '#eaecef', dark: '#121315' },
    lagoon: { light: '#e4f2f1', dark: '#0c2024' },
  };

  function readPreference(key) {
    try {
      return window.localStorage.getItem(key);
    } catch {
      return null;
    }
  }

  function resolveMode(preference) {
    if (preference === 'light' || preference === 'dark') {
      return preference;
    }
    const systemDark = typeof window.matchMedia === 'function'
      && window.matchMedia('(prefers-color-scheme: dark)').matches;
    return systemDark ? 'dark' : 'light';
  }

  const app = document.currentScript.dataset.app;
  const savedPalette = readPreference(`intelibill.${app}.palette.v1`);
  const palette = Object.hasOwn(canvases, savedPalette) ? savedPalette : 'ib-default';
  const mode = resolveMode(readPreference('intelibill.theme.v1'));
  const canvas = canvases[palette][mode];

  const root = document.documentElement;
  root.dataset.theme = mode;
  root.dataset.palette = palette;
  root.classList.toggle('dark', mode === 'dark');
  root.style.colorScheme = mode;
  root.style.setProperty('--ib-startup-canvas', canvas);
  document.querySelector('meta[name="theme-color"]:not([media])').content = canvas;
})();
