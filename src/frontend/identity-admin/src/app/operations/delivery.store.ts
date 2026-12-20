import { inject } from '@angular/core';
import { patchState, signalStore, withMethods, withState } from '@ngrx/signals';
import { AdminApi } from '../core/contracts';

export interface DeliverySummary {
  environment: string;
  sample: ({ observed: string; windowSeconds: number } & Record<string, number | string | boolean | null>) | null;
  source: string;
  observed: string;
  pending: number;
  oldestPending: string | null;
  quarantined: number;
  oldestCase: string | null;
}
export interface DeliveryEvent {
  id: string;
  position: number;
  type: string;
  occurred: string;
  state: string;
  attempts: number;
  received: string | null;
  applied: string | null;
  completed: string | null;
  leaseUntil: string | null;
}
interface DeliveryPage {
  items: DeliveryEvent[];
  next?: number;
}
interface DeliveryState {
  summary: DeliverySummary | null;
  product: string;
  page: DeliveryPage;
  preview: { product: string; from: number; to: number; eligible: number; complete: boolean } | null;
  busy: boolean;
  problem: boolean;
}
const initial: DeliveryState = {
  summary: null,
  product: '',
  page: { items: [] },
  preview: null,
  busy: false,
  problem: false,
};
export function validReplay(from: number, to: number) {
  return Number.isSafeInteger(from) && Number.isSafeInteger(to) && from > 0 && to >= from && to - from < 500;
}
export const DeliveryStore = signalStore(
  withState(initial),
  withMethods((store, api = inject(AdminApi)) => ({
    async loadSummary() {
      if (store.busy()) return;
      patchState(store, { busy: true, problem: false });
      try {
        const summary = await api.request<DeliverySummary>('operations/summary');
        patchState(store, { summary });
      } catch {
        patchState(store, { problem: true, summary: null });
      } finally {
        patchState(store, { busy: false });
      }
    },
    async history(product: string, before?: number) {
      if (store.busy() || !product.trim()) return;
      patchState(store, { busy: true, problem: false, product, page: { items: [] }, preview: null });
      try {
        const page = await api.request<DeliveryPage>('events/history', { product, before });
        patchState(store, { page });
      } catch {
        patchState(store, { problem: true });
      } finally {
        patchState(store, { busy: false });
      }
    },
    async review(from: number, to: number) {
      const product = store.product();
      if (!product || !validReplay(from, to) || store.busy()) return;
      patchState(store, { preview: null, busy: true, problem: false });
      try {
        const result = await api.request<{ eligible: number; complete: boolean }>('events/replay-review', {
          product,
          from,
          to,
        });
        patchState(store, { preview: { product, from, to, ...result } });
      } catch {
        patchState(store, { problem: true });
      } finally {
        patchState(store, { busy: false });
      }
    },
    clearReview() {
      patchState(store, { preview: null });
    },
  })),
);
