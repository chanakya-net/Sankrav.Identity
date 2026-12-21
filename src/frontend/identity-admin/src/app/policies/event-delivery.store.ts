import { inject } from '@angular/core';
import { patchState, signalStore, withMethods, withState } from '@ngrx/signals';
import { AdminApi, RequestFailure } from '../core/contracts';
import { digest } from '../core/command-intent';
import { Session } from '../core/session';

export interface DeliverySetting {
  environment: string;
  version: number;
  idleFallbackMinutes: number;
  defaultMinutes: number;
  changedAt: string;
  workers: { instance: string; current: boolean; version: number; observedAt: string | null }[];
  applied: number;
  expected: number;
}

export interface ChangeInterval {
  expectedVersion: number;
  idleFallbackMinutes: number;
  reason: string;
  operationId: string;
}

interface State {
  current: DeliverySetting | null;
  busy: boolean;
  notice: string;
  pending: ChangeInterval | null;
  unavailable: boolean;
}

const initial: State = { current: null, busy: false, notice: '', pending: null, unavailable: false };
const path = 'settings/event-delivery';

export const DeliverySettingStore = signalStore(
  withState(initial),
  withMethods((store, api = inject(AdminApi), session = inject(Session)) => {
    let generation = 0;
    async function refresh() {
      if (store.busy()) return;
      const epoch = ++generation;
      try {
        const current = await api.request<DeliverySetting>(path);
        if (epoch === generation) patchState(store, { current, unavailable: false });
      } catch (e) {
        if (epoch !== generation) return;
        if (e instanceof RequestFailure && e.status === 401) session.expire();
        patchState(store, { unavailable: true });
      }
    }

    function failure(e: unknown) {
      if (e instanceof RequestFailure && e.status === 401) session.expire();
      if (!(e instanceof RequestFailure) || e.status >= 500) {
        patchState(store, { notice: store.pending() ? 'uncertain' : 'proof' });
        return;
      }
      patchState(store, { pending: null, notice: e.status === 409 ? 'stale' : 'proof' });
    }

    async function save(change: ChangeInterval, proof?: { password: string; code: string }) {
      if (store.busy()) return;
      generation++;
      patchState(store, { busy: true, notice: '' });
      try {
        if (proof) {
          const intent = await digest([
            'settings',
            'event-delivery',
            change.expectedVersion,
            change.idleFallbackMinutes,
            change.reason,
          ]);
          await session.stepUp(proof.password, proof.code, 'settings.manage', change.operationId, intent);
          patchState(store, { pending: change });
        }
        const receipt = await api.request<{ operationId: string }>(path, change, 'PUT');
        if (receipt.operationId !== change.operationId) throw new RequestFailure(502);
        patchState(store, { pending: null, notice: 'saved', current: null });
      } catch (e) {
        failure(e);
      } finally {
        patchState(store, { busy: false });
        await refresh();
      }
    }
    return { refresh, save };
  }),
);
