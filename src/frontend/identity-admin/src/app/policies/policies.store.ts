import { inject } from '@angular/core';
import { patchState, signalStore, withMethods, withState } from '@ngrx/signals';
import { AdminApi, RequestFailure } from '../core/contracts';
import { Session } from '../core/session';

interface Draft {
  id: string;
  baseGeneration: number;
  maxAgeHours: number;
  reason: string;
  published: boolean;
}

interface Effective {
  generation: number;
  maxAgeHours: number;
  min: number;
  max: number;
  items: Draft[];
}

interface State {
  effective: Effective | null;
  busy: boolean;
  error: string;
  notice: string;
}

const initial: State = { effective: null, busy: false, error: '', notice: '' };

export const PoliciesStore = signalStore(
  withState(initial),
  withMethods((store, api = inject(AdminApi), session = inject(Session)) => {
    function failure(e: unknown) {
      if (e instanceof RequestFailure && e.status === 401) session.expire();
      else patchState(store, { error: 'Policy operation could not be confirmed. Reload the effective generation.' });
    }

    async function load() {
      patchState(store, { busy: true, error: '' });
      try {
        patchState(store, { effective: await api.request<Effective>('policies/effective') });
      } catch (e) {
        failure(e);
      } finally {
        patchState(store, { busy: false });
      }
    }

    async function propose(maxAgeHours: number, reason: string) {
      const baseGeneration = store.effective()?.generation;
      if (store.busy() || !baseGeneration || !Number.isInteger(maxAgeHours) || maxAgeHours < 1 || maxAgeHours > 2160)
        return;
      patchState(store, { busy: true, error: '', notice: '' });
      try {
        await api.request('policy-drafts', { operationId: crypto.randomUUID(), baseGeneration, maxAgeHours, reason });
        patchState(store, { notice: 'Policy draft recorded for independent approval.' });
        await load();
      } catch (e) {
        failure(e);
      } finally {
        patchState(store, { busy: false });
      }
    }

    async function approve(id: string, reason: string, password: string, code: string) {
      if (store.busy()) return;
      patchState(store, { busy: true, error: '', notice: '' });
      const operationId = crypto.randomUUID();
      try {
        await session.stepUp(password, code, 'policies.approve', operationId, id + '|' + reason.trim());
        await api.request('policy-drafts/' + id + '/decisions', { operationId, reason });
        patchState(store, { notice: 'New session-lifetime generation is effective.' });
        await load();
      } catch (e) {
        failure(e);
      } finally {
        patchState(store, { busy: false });
      }
    }
    return { load, propose, approve };
  }),
);
