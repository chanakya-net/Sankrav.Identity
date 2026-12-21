import { DestroyRef, inject } from '@angular/core';
import { patchState, signalStore, withMethods, withState } from '@ngrx/signals';
import { digest } from '../core/command-intent';
import { AdminApi, RequestFailure } from '../core/contracts';
import { Session } from '../core/session';
import { OperatorsStore } from './operators.store';

interface Action {
  id: string;
  kind: 'invite' | 'recover' | 'notice';
  grant: string;
}
const initial = { busy: false, code: '', error: '', notified: false };

export const HandoffStore = signalStore(
  withState(initial),
  withMethods(
    (
      store,
      api = inject(AdminApi),
      session = inject(Session),
      destroy = inject(DestroyRef),
      list = inject(OperatorsStore),
    ) => {
      let timer = 0;
      let epoch = 0;
      destroy.onDestroy(() => window.clearTimeout(timer));
      function clear() {
        epoch++;
        window.clearTimeout(timer);
        patchState(store, initial);
      }
      function stale(generation: number) {
        return generation !== epoch || destroy.destroyed;
      }
      async function issue(action: Action, reference: string, password: string, otp: string) {
        if (store.busy() || store.code()) return;
        patchState(store, { busy: true, error: '' });
        const generation = ++epoch;
        const body = { action: action.kind, reference: reference.trim(), operationId: crypto.randomUUID() };
        try {
          const intent = await digest(['operator-enrollment', action.id, body.action, body.reference]);
          if (stale(generation)) return;
          await session.stepUp(password, otp, action.grant, body.operationId, intent);
          if (stale(generation)) return;
          const response = await api.request<{ code: string | null; operationId: string }>(
            'operator-enrollment/' + action.id + '/' + action.grant,
            body,
          );
          if (stale(generation)) return;
          if (response.operationId !== body.operationId) throw new Error();
          if (action.kind === 'notice') {
            patchState(store, { busy: false, notified: true });
            await list.load();
            return;
          }
          if (!response.code) throw new Error();
          patchState(store, { busy: false, code: response.code });
          timer = window.setTimeout(clear, 900000);
        } catch (error) {
          if (error instanceof RequestFailure && error.status === 401) session.expire();
          if (stale(generation)) return;
          patchState(store, {
            busy: false,
            error: error instanceof RequestFailure && error.status === 429 ? 'limited' : 'failed',
          });
        }
      }
      return { clear, issue };
    },
  ),
);
