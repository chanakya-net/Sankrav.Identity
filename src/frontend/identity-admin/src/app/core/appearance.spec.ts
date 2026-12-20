import { TestBed } from '@angular/core/testing';
import { beforeEach, afterEach, describe, expect, it } from 'vitest';
import { IB_THEME_APP_ID, IbThemeService, IB_PALETTES, ibPaletteStorageKey } from '@identity/ui/theme';
import { available } from './workspaces';

function setup() {
  TestBed.configureTestingModule({ providers: [{ provide: IB_THEME_APP_ID, useValue: 'identity-admin' }] });
  return TestBed.inject(IbThemeService);
}
beforeEach(() => {
  const entries = new Map<string, string>();
  vi.stubGlobal('localStorage', {
    getItem: (key: string) => entries.get(key) ?? null,
    setItem: (key: string, value: string) => entries.set(key, value),
  });
});
afterEach(() => {
  vi.unstubAllGlobals();
});
describe('Operator shell', () => {
  it('does not expose unauthorized destinations for a deep link', () => {
    expect(available(['audit.read'], 'settings')?.key).toBe('audit');
    expect(available([], 'users')).toBeUndefined();
  });
  it('renders the five local palettes in each mode', () => {
    const theme = setup();
    expect(theme.paletteEnabled).toBe(true);
    expect(IB_PALETTES).toHaveLength(5);
    for (const p of IB_PALETTES) {
      theme.setPalette(p.id);
      for (const mode of ['light', 'dark', 'system'] as const) {
        theme.setPreference(mode);
        const root = document.documentElement;
        expect(root.dataset['palette']).toBe(p.id);
        expect(root.dataset['theme']).toBe(theme.resolvedTheme());
        expect(root.classList.contains('dark')).toBe(theme.isDark());
        expect(root.style.getPropertyValue('--ib-startup-canvas')).toMatch(/^#[0-9a-f]{6}$/);
      }
    }
    expect(window.localStorage.getItem(ibPaletteStorageKey('identity-admin'))).toBe('lagoon');
    expect(window.localStorage.getItem(ibPaletteStorageKey('identity-account'))).toBeNull();
  });
  it('falls back on corrupt storage and follows same-origin changes', () => {
    const key = ibPaletteStorageKey('identity-admin');
    window.localStorage.setItem(key, 'obsolete');
    const theme = setup();
    expect(theme.palette()).toBe('ib-default');
    window.localStorage.setItem(key, 'cobalt');
    window.dispatchEvent(new StorageEvent('storage', { key, storageArea: null }));
    expect(theme.palette()).toBe('cobalt');
  });
});
