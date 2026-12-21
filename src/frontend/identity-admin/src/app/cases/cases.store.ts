import { inject } from '@angular/core';
import { patchState, signalStore, withMethods, withState } from '@ngrx/signals';
import { AdminApi } from '../core/contracts';
import { Session } from '../core/session';

export interface CaseRow {
  id: string;
  kind: 'closure' | 'lost_factor';
  state: string;
  version: number;
  createdAt: string;
  assignedTo: string | null;
  claimable: boolean;
}
export interface CaseDetail extends CaseRow {
  participated: boolean;
  mayAttest: boolean;
  authorizedUntil: string | null;
  dependencies: { product: string; status: string }[];
  proposals: { version: number; recommendation: string; recorded: string }[];
  decisions: { version: number; decision: string; recorded: string }[];
  assignments: { version: number; reason: string; assigned_to: string; recorded: string }[];
  evidence: { category: string; recorded: string; reference: string | null }[];
  notices: {
    destination: string | null;
    attempts: number;
    lastAttempt?: string;
    evidenceAt?: string;
    dueAt?: string;
  }[];
}
interface CaseState {
  items: CaseRow[];
  detail: CaseDetail | null;
  busy: boolean;
  error: boolean;
}
const initial: CaseState = { items: [], detail: null, busy: false, error: false };
export const CasesStore = signalStore(
  withState(initial),
  withMethods((store, api = inject(AdminApi), session = inject(Session)) => ({
    async load(after?: string) {
      patchState(store, { busy: true, error: false, detail: null });
      try {
        const items = await api.request<CaseRow[]>('cases' + (after ? '?after=' + encodeURIComponent(after) : ''));
        patchState(store, { items });
      } catch {
        patchState(store, { error: true, items: [] });
      } finally {
        patchState(store, { busy: false });
      }
    },
    async open(id: string) {
      if (store.busy()) return;
      patchState(store, { busy: true, error: false, detail: null });
      try {
        const detail = await api.request<CaseDetail>('cases/' + encodeURIComponent(id));
        patchState(store, { detail });
      } catch {
        patchState(store, { error: true });
      } finally {
        patchState(store, { busy: false });
      }
    },
    async change(
      action: string,
      recommendation: string,
      reason: string,
      password: string,
      code: string,
      target?: string,
    ) {
      const detail = store.detail();
      if (!detail || store.busy()) return;
      const operationId = crypto.randomUUID();
      const grants: Record<string, string> = {
        claim: 'claim',
        transfer: 'claim',
        proposals: 'propose',
        reopen: 'propose',
        decisions: 'decide',
        activate: 'activate',
        'activate-recovery': 'activate',
      };
      const intent =
        `case:${detail.id}:${action}:${detail.version}:${reason}:${recommendation}` + (target ? ':' + target : '');
      patchState(store, { busy: true, error: false });
      try {
        await session.stepUp(password, code, 'cases.' + grants[action], operationId, intent);
        await api.request('cases/' + encodeURIComponent(detail.id) + '/' + action, {
          version: detail.version,
          operationId,
          reason,
          recommendation,
          target,
        });
        const items = await api.request<CaseRow[]>('cases');
        patchState(store, { items, detail: null });
      } catch {
        patchState(store, { error: true });
      } finally {
        patchState(store, { busy: false });
      }
    },
  })),
);
