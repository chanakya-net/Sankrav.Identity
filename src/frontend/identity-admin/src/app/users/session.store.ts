import { inject } from '@angular/core';
import { patchState, signalStore, withMethods, withState } from '@ngrx/signals';
import { AdminApi, RequestFailure } from '../core/contracts';
import { Session } from '../core/session';

export interface Device {
  sessionRef: string;
  label: string;
  mode: string;
  method: string;
  issued: string;
  lastSeen: string;
  expires: string;
  absoluteExpires: string;
  active: boolean;
  clients: { client: string; product: string }[];
  version: string;
}
interface Page {
  items: Device[];
  next?: string;
}
interface Review {
  view: Device;
  reason: string;
  operationId: string;
  remaining: number | null;
  reviewRef: string;
  intent: string;
  outcome?: string;
}
interface Receipt {
  outcome: string;
  operationId: string;
  observed: string;
  products: { product: string; delivery: string; logout: string; application: string }[];
}
const initial = {
  page: null as Page | null,
  review: null as Review | null,
  receipt: null as Receipt | null,
  pending: '',
  busy: false,
  notice: '',
  ended: false,
};
const root = (id: string) => 'users/' + encodeURIComponent(id) + '/sessions';
const target = (id: string, item: Device) => root(id) + '/' + encodeURIComponent(item.sessionRef);
export const SessionStore = signalStore(
  withState(initial),
  withMethods((store, api = inject(AdminApi), session = inject(Session)) => {
    let generation = 0;
    const current = (epoch: number) => epoch === generation && !!session.current();
    function fail(epoch: number, error: unknown) {
      if (!current(epoch)) return;
      if (error instanceof RequestFailure && error.status === 401) session.expire();
      const notice = error instanceof RequestFailure && error.status === 409 ? 'changed' : 'failed';
      patchState(store, { busy: false, review: null, notice });
    }
    async function check(operationId: string) {
      const epoch = ++generation;
      patchState(store, { busy: true, pending: operationId, notice: 'checking', review: null, page: null });
      try {
        const receipt = await api.request<Receipt>('session-receipts/' + encodeURIComponent(operationId));
        if (current(epoch)) patchState(store, { ...initial, receipt });
      } catch (error) {
        fail(epoch, error);
      }
    }
    return {
      cancel() {
        ++generation;
        patchState(store, initial);
      },
      async list(id: string, ended = false, cursor?: string) {
        const epoch = ++generation;
        patchState(store, { ...initial, ended, busy: true });
        try {
          const query = new URLSearchParams({ state: ended ? 'ended' : 'active' });
          if (cursor) query.set('cursor', cursor);
          const page = await api.request<Page>(root(id) + '?' + query.toString());
          if (current(epoch)) patchState(store, { page, busy: false });
        } catch (error) {
          fail(epoch, error);
        }
      },
      async inspect(id: string, item: Device, reason: string) {
        const epoch = ++generation;
        const request = { reason, operationId: crypto.randomUUID() };
        patchState(store, { busy: true, review: null, notice: '' });
        try {
          const result = await api.request<Review>(target(id, item) + '/review', request);
          if (!current(epoch)) return;
          if (result.outcome === 'ended') patchState(store, { ...initial, notice: 'ended' });
          else patchState(store, { review: { ...result, ...request }, busy: false });
        } catch (error) {
          fail(epoch, error);
        }
      },
      async confirm(id: string, password: string, code: string) {
        const reviewed = store.review();
        if (!reviewed || store.busy()) return;
        const epoch = ++generation;
        const { operationId, intent, reason, reviewRef, view } = reviewed;
        patchState(store, { busy: true });
        try {
          const operator = await session.stepUp(password, code, 'sessions.revoke', operationId, intent);
          if (
            !current(epoch) ||
            operator.id !== session.current()?.id ||
            operator.version !== session.current()?.version
          )
            return;
          const command = { operationId, reason, reviewRef, expectedVersion: view.version };
          patchState(store, { pending: operationId, review: null });
          const receipt = await api.request<Receipt>(target(id, view) + '/revoke', command);
          if (current(epoch)) patchState(store, { ...initial, receipt });
        } catch (error) {
          if (current(epoch) && store.pending() && (!(error instanceof RequestFailure) || error.status >= 500)) {
            await check(operationId);
          } else {
            if (current(epoch)) patchState(store, { pending: '' });
            fail(epoch, error);
          }
        }
      },
      check,
    };
  }),
);
