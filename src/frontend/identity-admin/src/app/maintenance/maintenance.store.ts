import { DestroyRef, inject } from '@angular/core';
import { patchState, signalStore, withMethods, withState } from '@ngrx/signals';
import { MaintenanceApi, MaintenanceFailure, type Inventory, type Outcome, type Task } from './maintenance-api';
import { readFields } from './maintenance-input';

interface State {
  phase: 'loading' | 'ready' | 'running' | 'exiting' | 'closed' | 'expired' | 'unavailable';
  inventory: Inventory | null;
  task: Task | null;
  error: string;
  detail: string;
  operation: string;
  result: Outcome | null;
}

const blank = { error: '', detail: '', operation: '', result: null };
const initial: State = { ...blank, phase: 'loading', inventory: null, task: null };

export const MaintenanceStore = signalStore(
  withState(initial),
  withMethods((store, api = inject(MaintenanceApi), destroy = inject(DestroyRef)) => {
    let idle = 0;
    let expires = 0;
    const clear = (phase: State['phase'], error = '') => {
      window.clearTimeout(idle);
      api.clear();
      patchState(store, { ...initial, phase, error });
    };
    function schedule() {
      window.clearTimeout(idle);
      idle = window.setTimeout(() => clear('expired'), Math.min(expires - Date.now(), 900000));
    }
    destroy.onDestroy(() => clear('closed'));
    async function open() {
      expires = Date.now() + 3600000;
      try {
        const inventory = await api.open();
        if (store.phase() !== 'loading') return api.clear();
        patchState(store, { inventory, phase: 'ready', task: inventory.operations[0] ?? null });
        schedule();
      } catch (error) {
        clear(error instanceof MaintenanceFailure && error.code === 'expired' ? 'expired' : 'unavailable');
      }
    }
    async function run(task: Task, data: FormData, confirmed: boolean) {
      if (store.phase() !== 'ready' || store.task() !== task || (task.confirm && !confirmed)) return;
      window.clearTimeout(idle);
      patchState(store, { ...blank, phase: 'running' });
      try {
        const fields = await readFields(task, data);
        if (store.phase() !== 'running') return;
        const operation = crypto.randomUUID();
        patchState(store, { operation });
        const result = await api.run(task.id, fields, operation, confirmed);
        if (store.phase() === 'running') patchState(store, { result, phase: 'ready' });
      } catch (error) {
        if (store.phase() !== 'running') return;
        const failure = error instanceof MaintenanceFailure ? error : new MaintenanceFailure('disconnected');
        if (failure.code === 'expired') return clear('expired');
        patchState(store, { error: failure.code, detail: failure.detail, phase: 'ready' });
      } finally {
        if (store.phase() === 'ready') schedule();
      }
    }
    async function exit() {
      if (store.phase() !== 'ready') return;
      window.clearTimeout(idle);
      patchState(store, { ...initial, phase: 'exiting' });
      try {
        await api.exit();
        clear('closed');
      } catch {
        clear('closed', 'exit');
      }
    }
    return {
      open,
      run,
      exit,
      forget: () => clear('closed'),
      choose(task: Task) {
        if (store.phase() === 'ready' && store.inventory()?.operations.includes(task))
          patchState(store, { ...blank, task });
      },
    };
  }),
);
