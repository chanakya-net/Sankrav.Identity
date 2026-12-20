import { productName } from '../core/labels';
import { computed } from '@angular/core';
import { signalStore, withState, withComputed, withMethods, patchState } from '@ngrx/signals';
import type { AccountState, DirectoryPage, Transition } from '../core/contracts';

interface DirectoryState {
  page: DirectoryPage;
  query: string;
  status: AccountState | 'all';
  selected: string;
  problem: string;
  notice: string;
  saving: boolean;
  loading: boolean;
  uncertain: Transition | null;
}
const initial: DirectoryState = {
  page: { items: [] },
  query: '',
  status: 'all',
  selected: '',
  problem: '',
  notice: '',
  saving: false,
  loading: false,
  uncertain: null,
};
export const DirectoryStore = signalStore(
  withState(initial),
  withComputed(({ page, selected, saving, uncertain }) => ({
    person: computed(() => page.items().find((item) => item.id === selected())),
    rows: computed(() => page.items().map((p) => ({ ...p, productsLabel: p.products.map(productName).join(', ') }))),
    locked: computed(() => saving() || uncertain() !== null),
    filters: computed(() =>
      (['all', 'active', 'disabled', 'pending', 'closed', 'locked'] as const)
        .map((key) => ({ key, count: page().counts?.[key] ?? 0 }))
        .filter(({ key, count }) => count > 0 || ['all', 'active', 'disabled'].includes(key)),
    ),
  })),
  withMethods((store) => ({
    update(value: Partial<DirectoryState>) {
      patchState(store, value);
    },
    replace(page: DirectoryPage) {
      const id = store.selected();
      const selected = page.items.some((item) => item.id === id) ? id : (page.items[0]?.id ?? '');
      patchState(store, { page, selected, loading: false });
    },
  })),
);
