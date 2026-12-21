import { DestroyRef, inject } from '@angular/core';
import { patchState, signalStore, withMethods, withState } from '@ngrx/signals';
import { digest } from '../core/command-intent';
import { AdminApi, RequestFailure } from '../core/contracts';
import { Session } from '../core/session';

export type Action = 'closure' | 'identity' | 'retention' | 'product' | 'delivered' | 'failed' | 'authorize';
export interface Target {
  action: Action;
  id: string;
  version: number;
  destination?: string;
}
interface Attempt extends Target {
  reference: string;
  operationId: string;
}
interface State {
  busy: boolean;
  error: string;
  retry: Attempt | null;
  completed: string;
}

const initial: State = { busy: false, error: '', retry: null, completed: '' };

export function intent(target: Target, reference: string) {
  return digest(['case-custody', target.id, target.version, target.action, reference, target.destination]);
}

function message(status: number) {
  if (status === 400) return 'invalid';
  if (status === 403) return 'denied';
  if (status === 409 || status === 404) return 'conflict';
  return 'unavailable';
}

export const CustodyStore = signalStore(
  withState(initial),
  withMethods((store, api = inject(AdminApi), session = inject(Session), destroy = inject(DestroyRef)) => {
    function failure(error: unknown, attempt?: Attempt) {
      const status = error instanceof RequestFailure ? error.status : 0;
      if (status === 401) session.expire();
      const retry = attempt && message(status) === 'unavailable' ? attempt : null;
      patchState(store, { busy: false, error: message(status), retry });
    }
    async function send(attempt: Attempt) {
      if (destroy.destroyed) return;
      const { id, ...body } = attempt;
      const path = body.action === 'closure' ? 'users/' + id + '/deletion-review' : 'cases/' + id + '/attest';
      patchState(store, { busy: true, error: '' });
      try {
        const result = await api.request<{ id: string; version: number }>(path, body);
        if (!result.id || (body.action !== 'closure' && result.id !== id)) throw new Error();
        patchState(store, { ...initial, completed: result.id });
      } catch (e) {
        failure(e, attempt);
      }
    }
    return {
      async submit(target: Target, reference: string, password: string, code: string) {
        if (store.busy() || store.retry() || store.completed()) return;
        const grant = target.action === 'closure' ? 'users.close' : 'cases.attest';
        const attempt = { ...target, reference, operationId: crypto.randomUUID() };
        patchState(store, { busy: true, error: '' });
        try {
          const hash = await intent(target, reference);
          if (destroy.destroyed) return;
          await session.stepUp(password, code, grant, attempt.operationId, hash);
        } catch (e) {
          failure(e);
          return;
        }
        return send(attempt);
      },
      async retryLast() {
        const retry = store.retry();
        if (!store.busy() && retry) await send(retry);
      },
      reset() {
        if (!store.busy()) patchState(store, initial);
      },
    };
  }),
);
