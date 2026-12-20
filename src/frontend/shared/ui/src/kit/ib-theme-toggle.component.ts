import { NgTemplateOutlet } from '@angular/common';
import { ChangeDetectionStrategy, Component, computed, inject, input, signal } from '@angular/core';
import { LucideMonitor, LucideMoon, LucideSun } from '@lucide/angular';
import { BrnPopover, BrnPopoverContent, BrnPopoverTrigger } from '@spartan-ng/brain/popover';
import { BrnToggleGroup, BrnToggleGroupItem, type ToggleValue } from '@spartan-ng/brain/toggle-group';

import {
  IB_PALETTES,
  IbThemeService,
  type IbPaletteId,
  type IbResolvedTheme,
  type IbThemePreference,
} from '../theme/ib-theme.service';
import { IbSegmentedControlComponent, type IbSegmentedOption } from './ib-segmented-control.component';

interface PaletteSwatchTokens {
  readonly primary: string;
  readonly canvas: string;
  readonly border: string;
  readonly check: string;
}

interface PaletteSwatchOption extends PaletteSwatchTokens {
  readonly id: IbPaletteId;
  readonly name: string;
}

const PALETTE_SWATCHES: Record<IbPaletteId, Record<IbResolvedTheme, PaletteSwatchTokens>> = {
  'ib-default': {
    light: { primary: '#c2410c', canvas: '#f7f7f5', border: '#cdc9bf', check: '#ffffff' },
    dark: { primary: '#e57a54', canvas: '#0f1115', border: '#37404f', check: '#180e0a' },
  },
  'indigo-ink': {
    light: { primary: '#504c8c', canvas: '#f1f2f7', border: '#b8bad0', check: '#ffffff' },
    dark: { primary: '#b7b1ed', canvas: '#1a1b29', border: '#4b4f70', check: '#1a1b29' },
  },
  cobalt: {
    light: { primary: '#2452b5', canvas: '#edf2fc', border: '#a7bce0', check: '#ffffff' },
    dark: { primary: '#93b4ff', canvas: '#10192b', border: '#3c507c', check: '#10192b' },
  },
  graphite: {
    light: { primary: '#353a43', canvas: '#eaecef', border: '#aeb3bc', check: '#ffffff' },
    dark: { primary: '#e2e3e5', canvas: '#121315', border: '#4d5159', check: '#121315' },
  },
  lagoon: {
    light: { primary: '#006a75', canvas: '#e4f2f1', border: '#94c3be', check: '#ffffff' },
    dark: { primary: '#6ad0d5', canvas: '#0c2024', border: '#386b78', check: '#0c2024' },
  },
};

@Component({
  selector: 'ib-theme-toggle',
  standalone: true,
  imports: [
    BrnPopover,
    BrnPopoverContent,
    BrnPopoverTrigger,
    BrnToggleGroup,
    BrnToggleGroupItem,
    IbSegmentedControlComponent,
    LucideMonitor,
    LucideMoon,
    LucideSun,
    NgTemplateOutlet,
  ],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './ib-theme-toggle.component.html',
  styleUrl: './ib-theme-toggle.component.css',
  host: {
    '[class.is-inline]': "mode() === 'segmented'",
  },
})
export class IbThemeToggleComponent {
  protected readonly theme = inject(IbThemeService);
  protected readonly popoverOpen = signal(false);

  readonly mode = input<'segmented' | 'cycle'>('cycle');
  readonly ariaLabel = input('');
  readonly lightLabel = input('');
  readonly darkLabel = input('');
  readonly systemLabel = input('');
  readonly appearanceLabel = input('');
  readonly paletteLabel = input('');
  readonly modeLabel = input('');
  readonly align = input<'start' | 'center' | 'end'>('end');

  readonly options = computed<readonly IbSegmentedOption<IbThemePreference>[]>(() => [
    { value: 'light', label: this.lightLabel(), icon: LucideSun.icon },
    { value: 'dark', label: this.darkLabel(), icon: LucideMoon.icon },
    { value: 'system', label: this.systemLabel(), icon: LucideMonitor.icon },
  ]);

  readonly paletteSwatches = computed<readonly PaletteSwatchOption[]>(() => {
    const resolved = this.theme.resolvedTheme();
    return IB_PALETTES.map((entry) => ({
      id: entry.id,
      name: entry.name,
      ...PALETTE_SWATCHES[entry.id][resolved],
    }));
  });

  readonly showPalettePicker = computed(
    () => this.theme.paletteEnabled && this.paletteLabel().trim().length > 0,
  );

  readonly selectedPaletteName = computed(() => {
    const active = this.theme.palette();
    return IB_PALETTES.find((entry) => entry.id === active)?.name ?? IB_PALETTES[0].name;
  });

  readonly resolvedAppearanceLabel = computed(() => this.appearanceLabel() || this.ariaLabel());

  readonly resolvedModeLabel = computed(() => this.modeLabel() || this.ariaLabel());

  readonly cycleAriaLabel = computed(() => {
    const pref = this.theme.preference();
    const activeLabel =
      pref === 'light'
        ? this.lightLabel()
        : pref === 'dark'
          ? this.darkLabel()
          : this.systemLabel();
    const base = this.ariaLabel();
    return base && activeLabel ? `${base}: ${activeLabel}` : base || activeLabel;
  });

  onPaletteChange(next: ToggleValue<IbPaletteId>): void {
    if (typeof next === 'string' && next !== this.theme.palette()) {
      this.theme.setPalette(next as IbPaletteId);
    }
  }

  onPaletteKeydown(event: KeyboardEvent): void {
    const group = event.currentTarget as HTMLElement | null;
    const buttons = Array.from(group?.querySelectorAll<HTMLButtonElement>('button') ?? []);
    const currentIndex = buttons.indexOf(event.target as HTMLButtonElement);
    if (currentIndex < 0 || buttons.length === 0) {
      return;
    }

    const nextIndex = this.resolveArrowIndex(event.key, currentIndex, buttons.length);
    if (nextIndex < 0) {
      return;
    }

    event.preventDefault();
    buttons[nextIndex].focus();
    buttons[nextIndex].click();
  }

  private resolveArrowIndex(key: string, current: number, length: number): number {
    if (key === 'ArrowRight' || key === 'ArrowDown') {
      return (current + 1) % length;
    }
    if (key === 'ArrowLeft' || key === 'ArrowUp') {
      return (current - 1 + length) % length;
    }
    if (key === 'Home') {
      return 0;
    }
    if (key === 'End') {
      return length - 1;
    }
    return -1;
  }

  onPopoverStateChanged(state: 'open' | 'closed'): void {
    const open = state === 'open';
    if (this.popoverOpen() !== open) {
      this.popoverOpen.set(open);
    }
  }

  onPopoverClosed(): void {
    if (this.popoverOpen()) {
      this.popoverOpen.set(false);
    }
  }
}
