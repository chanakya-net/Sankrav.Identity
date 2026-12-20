import { inject } from '@angular/core';
import { patchState, signalStore, withMethods, withState } from '@ngrx/signals';
import { AdminApi } from '../core/contracts';

export interface AuditFilter {
  from: string;
  until: string;
  operator?: string;
  action?: string;
  outcome?: string;
  correlation?: string;
  target?: string;
  product?: string;
}
export interface AuditLine {
  position: number;
  id: string;
  recorded: string;
  operator: string;
  action: string;
  outcome: string;
}
interface AuditState {
  filter: AuditFilter | null;
  items: AuditLine[];
  next: number | null;
  exportId: string | null;
  busy: boolean;
  problem: boolean;
}
const initial: AuditState = { filter: null, items: [], next: null, exportId: null, busy: false, problem: false };
const guid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export function validFilter(filter: AuditFilter) {
  const from = Date.parse(filter.from);
  const until = Date.parse(filter.until);
  return (
    Number.isFinite(from) &&
    Number.isFinite(until) &&
    until > from &&
    until - from <= 31 * 86_400_000 &&
    (!filter.target || guid.test(filter.target)) &&
    (!filter.correlation || guid.test(filter.correlation))
  );
}
export const AuditStore = signalStore(
  withState(initial),
  withMethods((store, api = inject(AdminApi)) => ({
    async search(filter: AuditFilter, before?: number) {
      if (!validFilter(filter) || store.busy()) return;
      patchState(store, { busy: true, problem: false, filter, items: [], next: null, exportId: null });
      try {
        const result = await api.request<{ items: AuditLine[]; next: number | null }>('audit/search', {
          filter,
          before,
        });
        patchState(store, result);
      } catch {
        patchState(store, { problem: true });
      } finally {
        patchState(store, { busy: false });
      }
    },
    async export(reason: string) {
      const filter = store.filter();
      if (!filter || store.busy() || !['incident', 'compliance', 'access_review'].includes(reason)) return;
      patchState(store, { busy: true, problem: false, exportId: null });
      try {
        const result = await api.request<{ id: string }>('audit/exports', { filter, reason });
        if (!guid.test(result.id)) throw new Error('Invalid export reference');
        patchState(store, { exportId: result.id });
      } catch {
        patchState(store, { problem: true });
      } finally {
        patchState(store, { busy: false });
      }
    },
    clear() {
      patchState(store, { filter: null, items: [], next: null, exportId: null, problem: false });
    },
  })),
);
