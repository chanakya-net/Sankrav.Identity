import { InjectionToken } from '@angular/core';
export type IbThemePreference = 'system' | 'light' | 'dark';
export type IbResolvedTheme = 'light' | 'dark';
export type IbThemeAppId = 'identity-admin' | 'identity-account';

export const IB_PALETTES = /* @__PURE__ */ Object.freeze([
  /* @__PURE__ */ Object.freeze({ id: 'ib-default', name: 'IB-Default' } as const),
  /* @__PURE__ */ Object.freeze({ id: 'indigo-ink', name: 'Indigo Ink' } as const),
  /* @__PURE__ */ Object.freeze({ id: 'cobalt', name: 'Cobalt' } as const),
  /* @__PURE__ */ Object.freeze({ id: 'graphite', name: 'Graphite' } as const),
  /* @__PURE__ */ Object.freeze({ id: 'lagoon', name: 'Lagoon' } as const),
] as const);

export type IbPaletteDefinition = (typeof IB_PALETTES)[number];
export type IbPaletteId = IbPaletteDefinition['id'];

export const IB_DEFAULT_PALETTE: IbPaletteId = 'ib-default';
export const IB_THEME_STORAGE_KEY = 'intelibill.theme.v1';
export const IB_THEME_APP_ID = /* @__PURE__ */ new InjectionToken<IbThemeAppId>('IB_THEME_APP_ID');

// Match tokens.css and the head bootstrap without depending on stylesheet load order.
export const PALETTE_CANVASES: Record<IbPaletteId, Record<IbResolvedTheme, string>> = {
  'ib-default': { light: '#f7f7f5', dark: '#0f1115' },
  'indigo-ink': { light: '#f1f2f7', dark: '#1a1b29' },
  cobalt: { light: '#edf2fc', dark: '#10192b' },
  graphite: { light: '#eaecef', dark: '#121315' },
  lagoon: { light: '#e4f2f1', dark: '#0c2024' },
};
const PALETTE_IDS: ReadonlySet<string> = /* @__PURE__ */ new Set(IB_PALETTES.map((entry) => entry.id));

export function ibPaletteStorageKey(appId: IbThemeAppId): string {
  return `intelibill.${appId}.palette.v1`;
}

export function isThemePreference(value: unknown): value is IbThemePreference {
  return value === 'system' || value === 'light' || value === 'dark';
}

export function isPaletteId(value: unknown): value is IbPaletteId {
  return typeof value === 'string' && PALETTE_IDS.has(value);
}
