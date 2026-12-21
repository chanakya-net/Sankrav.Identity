import { DestroyRef, inject } from '@angular/core';
import { patchState, signalStore, withMethods, withState } from '@ngrx/signals';
import { AdminApi, RequestFailure } from '../core/contracts';
import { Session } from '../core/session';
import { intent, type Command, type Inventory } from './server';

interface State {
  inventory: Inventory | null;
  retry: Command | null;
  busy: boolean;
  error: string;
}
const initial: State = { inventory: null, retry: null, busy: false, error: '' };
const known = ['workload', 'owner', 'publicOrigin', 'extraOrigins', 'receiverOrigin', 'certificate'];

function failure(error: unknown) {
  if (!(error instanceof RequestFailure)) return 'unavailable';
  if (error.status === 403) return 'denied';
  if (error.status === 409) return 'conflict';
  if (error.status === 400) return 'invalid';
  if (error.status !== 422) return 'unavailable';
  const field = (error.detail as { field?: string })?.field;
  return field && known.includes(field) ? field : 'invalid';
}

export const ServersStore = signalStore(
  withState(initial),
  withMethods((store, api = inject(AdminApi), session = inject(Session), destroy = inject(DestroyRef)) => {
    function failed(error: unknown, command?: Command) {
      if (error instanceof RequestFailure && error.status === 401) session.expire();
      const key = failure(error);
      const retry = key === 'unavailable' && command ? command : null;
      patchState(store, { busy: false, error: key, retry });
    }
    async function load() {
      if (store.busy() || destroy.destroyed) return;
      patchState(store, { busy: true, error: '' });
      try {
        const inventory = await api.request<Inventory>('servers');
        patchState(store, { ...initial, inventory });
      } catch (error) {
        failed(error);
      }
    }
    async function send(command: Command) {
      if (destroy.destroyed) return false;
      patchState(store, { busy: true, error: '' });
      try {
        const result = await api.request<{ operationId: string }>('servers', command);
        if (result.operationId !== command.operationId) throw new Error();
      } catch (error) {
        failed(error, command);
        return false;
      }
      patchState(store, { busy: false, retry: null, inventory: null });
      await load();
      return true;
    }
    async function submit(command: Command, password: string, code: string) {
      if (store.busy() || store.retry()) return false;
      patchState(store, { busy: true, error: '' });
      try {
        await session.stepUp(password, code, 'applications.manage', command.operationId, await intent(command));
      } catch (error) {
        failed(error);
        return false;
      }
      return send(command);
    }
    return {
      load,
      submit,
      retryLast() {
        const command = store.retry();
        return !store.busy() && command ? send(command) : Promise.resolve(false);
      },
      clear() {
        patchState(store, { retry: null, error: '' });
      },
    };
  }),
);
