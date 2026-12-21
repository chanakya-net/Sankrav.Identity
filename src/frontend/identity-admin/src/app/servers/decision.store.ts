import { DestroyRef, inject } from '@angular/core';
import { patchState, signalStore, withMethods, withState } from '@ngrx/signals';
import { AdminApi, RequestFailure } from '../core/contracts';
import { Session } from '../core/session';
import { decision, decisionIntent, ready, reviewer, type Choice, type Decision, type Outcome } from './decision';

interface State {
  busy: boolean;
  error: string;
  retry: Decision | null;
  polling: boolean;
  terminal: boolean;
}
const initial: State = { busy: false, error: '', retry: null, polling: false, terminal: false };
const failures = [
  'waiting',
  'certificate',
  'dns',
  'network',
  'invalid',
  'inUse',
  'addresses',
  'expiry',
  'conflict',
  'unavailable',
  'denied',
];

function failure(code?: string | null) {
  return code && failures.includes(code) ? code : 'unavailable';
}

function errorState(error: unknown, body?: Decision): Partial<State> {
  const status = error instanceof RequestFailure ? error.status : 0;
  if (!body && (status === 400 || status === 403)) return { ...initial, error: 'credentials' };
  if (!status || status >= 500 || status === 429 || status === 408) {
    return { busy: false, retry: body ?? null, error: status === 429 ? 'rateLimit' : 'unavailable' };
  }
  const detail = error instanceof RequestFailure ? (error.detail as { field?: string })?.field : null;
  const key = status === 403 ? 'denied' : 'conflict';
  return { ...initial, terminal: true, error: status === 422 ? failure(detail) : key };
}

export const DecisionStore = signalStore(
  withState(initial),
  withMethods((store, api = inject(AdminApi), session = inject(Session), destroy = inject(DestroyRef)) => {
    function failed(error: unknown, body?: Decision) {
      if (error instanceof RequestFailure && error.status === 401) session.expire();
      patchState(store, errorState(error, body));
    }
    async function poll(body: Decision) {
      patchState(store, { polling: true });
      const deadline = Date.now() + 15000;
      while (!destroy.destroyed && Date.now() < deadline) {
        const result = await api.request<Outcome>('servers/decisions/' + body.operationId);
        if (destroy.destroyed) return;
        if (result.status === 'approved' || result.status === 'declined') return result.status;
        if (result.status !== 'pending') {
          patchState(store, { ...initial, terminal: true, error: failure(result.error) });
          return;
        }
        await new Promise((resolve) => window.setTimeout(resolve, 1000));
      }
      patchState(store, { busy: false, retry: body, error: 'processing' });
      return;
    }
    async function send(id: string, body: Decision) {
      if (destroy.destroyed) return;
      patchState(store, { busy: true, error: '' });
      try {
        if (!store.polling()) {
          const result = await api.request<{ operationId: string }>('servers/' + id + '/decision', body);
          if (result.operationId !== body.operationId) throw new Error();
        }
        return await poll(body);
      } catch (error) {
        failed(error, body);
        return;
      }
    }
    async function submit(choice: Choice, evidence: string, password: string, code: string) {
      if (store.busy() || store.retry() || store.terminal()) return;
      const { request, action } = choice;
      if (!reviewer(session.current(), request) || (action === 'approve' && !ready(request))) {
        patchState(store, { error: 'denied' });
        return;
      }
      patchState(store, { busy: true, error: '' });
      const body = decision(choice, evidence);
      try {
        const hash = await decisionIntent(request.id, body);
        if (destroy.destroyed) return;
        await session.stepUp(password, code, 'applications.approve', body.operationId, hash);
      } catch (error) {
        failed(error);
        return;
      }
      return send(request.id, body);
    }
    return {
      submit,
      async retryLast(id: string) {
        const body = store.retry();
        if (!store.busy() && body) return send(id, body);
        return;
      },
    };
  }),
);
