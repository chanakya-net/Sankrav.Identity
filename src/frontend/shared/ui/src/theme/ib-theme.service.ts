import { savePreference, tryReadStorageItem } from './storage';
import { DOCUMENT } from '@angular/common';
import { DestroyRef, Injectable, computed, inject, signal } from '@angular/core';

import {
  IB_DEFAULT_PALETTE,
  IB_THEME_APP_ID,
  IB_THEME_STORAGE_KEY,
  PALETTE_CANVASES,
  ibPaletteStorageKey,
  isPaletteId,
  isThemePreference,
  type IbPaletteId,
  type IbResolvedTheme,
  type IbThemePreference,
} from './palette';
export * from './palette';

@Injectable({ providedIn: 'root' })
export class IbThemeService {
  private readonly document = inject(DOCUMENT);
  private readonly destroyRef = inject(DestroyRef);
  private readonly appId = inject(IB_THEME_APP_ID, { optional: true });
  private readonly paletteStorageKey = this.appId ? ibPaletteStorageKey(this.appId) : null;

  private readonly preferenceSignal = signal<IbThemePreference>(this.readStoredPreference());
  private readonly paletteSignal = signal<IbPaletteId>(this.readStoredPalette());
  private readonly systemDarkSignal = signal<boolean>(this.readSystemDark());

  readonly paletteEnabled = this.appId !== null;
  readonly preference = this.preferenceSignal.asReadonly();
  readonly palette = this.paletteSignal.asReadonly();
  readonly resolvedTheme = computed<IbResolvedTheme>(() => {
    const pref = this.preferenceSignal();
    if (pref === 'system') {
      return this.systemDarkSignal() ? 'dark' : 'light';
    }
    return pref;
  });
  readonly isDark = computed(() => this.resolvedTheme() === 'dark');

  constructor() {
    this.applyTheme(this.resolvedTheme(), this.paletteSignal());
    this.listenToSystemChanges();
    this.listenToStorageChanges();
  }

  setPreference(preference: IbThemePreference): void {
    const next = isThemePreference(preference) ? preference : 'system';
    this.preferenceSignal.set(next);
    savePreference(this.document, IB_THEME_STORAGE_KEY, next);
    this.applyTheme(this.resolvedTheme(), this.paletteSignal());
  }

  setPalette(palette: IbPaletteId): void {
    const next: IbPaletteId = isPaletteId(palette) ? palette : IB_DEFAULT_PALETTE;
    this.paletteSignal.set(next);
    savePreference(this.document, this.paletteStorageKey, next);
    this.applyTheme(this.resolvedTheme(), next);
  }

  cyclePreference(): IbThemePreference {
    const current = this.preferenceSignal();
    const next: IbThemePreference = current === 'system' ? 'light' : current === 'light' ? 'dark' : 'system';
    this.setPreference(next);
    return next;
  }

  private readStoredPreference(): IbThemePreference {
    const result = tryReadStorageItem(this.document, IB_THEME_STORAGE_KEY);
    return result.readable && isThemePreference(result.value) ? result.value : 'system';
  }

  private readStoredPalette(): IbPaletteId {
    if (!this.paletteStorageKey) {
      return IB_DEFAULT_PALETTE;
    }
    const result = tryReadStorageItem(this.document, this.paletteStorageKey);
    return result.readable && isPaletteId(result.value) ? result.value : IB_DEFAULT_PALETTE;
  }

  private readSystemDark(): boolean {
    const win = this.document.defaultView;
    if (!win || typeof win.matchMedia !== 'function') {
      return false;
    }
    return win.matchMedia('(prefers-color-scheme: dark)').matches;
  }

  private listenToSystemChanges(): void {
    const win = this.document.defaultView;
    if (!win || typeof win.matchMedia !== 'function') {
      return;
    }
    const query = win.matchMedia('(prefers-color-scheme: dark)');
    const handler = (event: MediaQueryListEvent) => {
      this.systemDarkSignal.set(event.matches);
      this.applyTheme(this.resolvedTheme(), this.paletteSignal());
    };
    query.addEventListener('change', handler);
    this.destroyRef.onDestroy(() => query.removeEventListener('change', handler));
  }

  private listenToStorageChanges(): void {
    const win = this.document.defaultView;
    if (!win) {
      return;
    }
    const handler = (event: StorageEvent) => {
      if (this.isForeignStorageArea(win, event)) {
        return;
      }
      this.reconcileStorageEvent(event.key);
    };
    win.addEventListener('storage', handler);
    this.destroyRef.onDestroy(() => win.removeEventListener('storage', handler));
  }

  private reconcileStorageEvent(key: string | null): void {
    if (key === null) {
      const preferenceUpdated = this.syncPreferenceFromStorage();
      const paletteUpdated = this.syncPaletteFromStorage();
      if (preferenceUpdated || paletteUpdated) {
        this.applyTheme(this.resolvedTheme(), this.paletteSignal());
      }
      return;
    }
    if (key === IB_THEME_STORAGE_KEY) {
      if (this.syncPreferenceFromStorage()) {
        this.applyTheme(this.resolvedTheme(), this.paletteSignal());
      }
      return;
    }
    if (this.paletteStorageKey && key === this.paletteStorageKey && this.syncPaletteFromStorage()) {
      this.applyTheme(this.resolvedTheme(), this.paletteSignal());
    }
  }

  private syncPreferenceFromStorage(): boolean {
    const result = tryReadStorageItem(this.document, IB_THEME_STORAGE_KEY);
    if (!result.readable) {
      return false;
    }
    const next: IbThemePreference = isThemePreference(result.value) ? result.value : 'system';
    this.preferenceSignal.set(next);
    return true;
  }

  private syncPaletteFromStorage(): boolean {
    if (!this.paletteStorageKey) {
      return false;
    }
    const result = tryReadStorageItem(this.document, this.paletteStorageKey);
    if (!result.readable) {
      return false;
    }
    const next: IbPaletteId = isPaletteId(result.value) ? result.value : IB_DEFAULT_PALETTE;
    this.paletteSignal.set(next);
    return true;
  }

  private isForeignStorageArea(win: Window, event: StorageEvent): boolean {
    if (event.storageArea === null) {
      return false;
    }
    try {
      return event.storageArea !== win.localStorage;
    } catch {
      return true;
    }
  }

  private applyTheme(resolved: IbResolvedTheme, palette: IbPaletteId): void {
    const root = this.document.documentElement;
    if (!root) {
      return;
    }
    root.dataset['theme'] = resolved;
    root.dataset['palette'] = palette;
    root.classList.toggle('dark', resolved === 'dark');
    root.style.colorScheme = resolved;
    const themeColor = PALETTE_CANVASES[palette][resolved];
    root.style.setProperty('--ib-startup-canvas', themeColor);
    const meta = this.document.querySelector('meta[name="theme-color"]:not([media])');
    if (meta) {
      meta.setAttribute('content', themeColor);
    }
  }
}
