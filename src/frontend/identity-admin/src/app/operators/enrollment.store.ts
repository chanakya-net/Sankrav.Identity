import { DestroyRef, inject } from '@angular/core';
import { patchState, signalStore, withMethods, withState } from '@ngrx/signals';
import { RequestFailure } from '../core/contracts';

interface PendingEnrollment {
  ticket: string;
  key: string;
}

async function send(path: string, data: object) {
  const options = { redirect: 'error', cache: 'no-store', credentials: 'same-origin' } as const;
  const start = await fetch('/admin/v1/session/start', { ...options, signal: AbortSignal.timeout(10000) });
  if (!start.ok) throw new RequestFailure(start.status);
  const { csrf } = (await start.json()) as { csrf: string };
  const result = await fetch('/admin/v1/enrollment/' + path, {
    ...options,
    method: 'POST',
    signal: AbortSignal.timeout(10000),
    headers: { 'Content-Type': 'application/json', 'X-CSRF': csrf },
    body: JSON.stringify(data),
  });
  if (!result.ok) throw new RequestFailure(result.status);
  return result;
}

function failure(error: unknown, claim: boolean) {
  if (!(error instanceof RequestFailure)) return 'unknown';
  if (error.status === 429) return 'limited';
  if (error.status === 409 || (claim && error.status === 400)) return 'expired';
  return error.status === 400 ? 'bad' : 'unknown';
}

const initial = {
  pending: null as PendingEnrollment | null,
  busy: false,
  error: '',
  done: false,
};

export const EnrollmentStore = signalStore(
  withState(initial),
  withMethods((store, destroy = inject(DestroyRef)) => {
    let expiry = 0;
    let epoch = 0;
    function clear(error = '') {
      window.clearTimeout(expiry);
      epoch++;
      patchState(store, { ...initial, error });
    }
    destroy.onDestroy(() => window.clearTimeout(expiry));
    async function submit(values: object) {
      if (store.busy() || store.done()) return;
      const generation = ++epoch;
      const pending = store.pending();
      patchState(store, { busy: true, error: '' });
      try {
        if (!pending) {
          const response = await send('start', values);
          const claim = (await response.json()) as PendingEnrollment;
          if (generation !== epoch || destroy.destroyed) return;
          patchState(store, { ...initial, pending: claim });
          expiry = window.setTimeout(() => clear('expired'), 600000);
        } else {
          const response = await send('finish', { ...values, ticket: pending.ticket });
          if (generation !== epoch || destroy.destroyed) return;
          if (response.status !== 204) throw new Error();
          clear();
          patchState(store, { done: true });
        }
      } catch (error) {
        if (generation !== epoch || destroy.destroyed) return;
        const message = failure(error, !pending);
        if (message === 'expired') clear(message);
        else patchState(store, { busy: false, error: message });
      }
    }
    return {
      submit,
      clear,
      mismatch() {
        patchState(store, { error: 'mismatch' });
      },
    };
  }),
);
