import { inject } from '@angular/core';
import { patchState, signalStore, withMethods, withState } from '@ngrx/signals';
import { AdminApi, RequestFailure } from '../core/contracts';
import { digest } from '../core/command-intent';
import { Session } from '../core/session';
import {
  grants,
  nameProblem,
  validDays,
  type Action,
  type Fields,
  type Index,
  type Setup,
  type Proof,
} from './publishing';

interface Pending {
  path: string;
  body: { operationId: string; reason?: string; version?: number; destinationVersion?: string; digest?: string };
  next: string;
}
interface State {
  index: Index | null;
  setup: Setup | null;
  conflict: Setup | null;
  dirty: boolean;
  saving: boolean;
  busy: boolean;
  error: string;
  pending: Pending | null;
}
const initial: State = {
  index: null,
  setup: null,
  conflict: null,
  dirty: false,
  saving: false,
  busy: false,
  error: '',
  pending: null,
};
const path = 'application-setups';
function failure(e: unknown) {
  if (!(e instanceof RequestFailure)) return 'unavailable';
  if (e.status === 422) return (e.detail as { field?: string })?.field ?? 'invalid';
  if (e.status === 409) return 'conflict';
  if (e.status === 403) return 'denied';
  if (e.status === 400) return 'invalid';
  return 'unavailable';
}

function registrationChanged(previous: Setup | null, next: Setup | null) {
  return (
    !!next &&
    (next.closed !== previous?.closed ||
      (next.review?.decision.state === 'live' && previous?.review?.decision.state !== 'live'))
  );
}

export const DraftsStore = signalStore(
  withState(initial),
  withMethods((store, api = inject(AdminApi), session = inject(Session)) => {
    let request = 0;
    async function refreshStatus(id: string, epoch: number) {
      const setup = await api.request<Setup>(path + '/' + id);
      if (epoch !== request) return;
      const index = registrationChanged(store.setup(), setup) ? await api.request<Index>(path) : store.index();
      if (epoch === request) patchState(store, { setup, index });
    }
    function loadFailed(error: unknown, poll: boolean) {
      if (error instanceof RequestFailure && error.status === 401) session.expire();
      else if (!poll || !store.error()) patchState(store, { error: failure(error), busy: false });
    }
    async function load(id = '', poll = false) {
      if (poll && (store.busy() || store.pending())) return;
      const epoch = ++request;
      if (!poll) patchState(store, { busy: true, error: '' });
      try {
        if (poll) return await refreshStatus(id, epoch);
        const index = await api.request<Index>(path);
        const setup = id ? await api.request<Setup>(path + '/' + id) : null;
        if (epoch !== request) return;
        patchState(store, { ...initial, index, setup });
        history.replaceState({ setup: id, operator: session.current()?.id }, '');
      } catch (e) {
        if (epoch !== request) return;
        loadFailed(e, poll);
      }
    }
    async function send(command: Pending) {
      ++request;
      patchState(store, { busy: true, error: '' });
      try {
        const result = await api.request<{ operationId: string }>(command.path, command.body);
        if (result.operationId !== command.body.operationId) throw new Error();
        patchState(store, { pending: null });
        await load(command.next);
      } catch (e) {
        if (e instanceof RequestFailure && e.status === 401) session.expire();
        const error = failure(e);
        patchState(store, { busy: false, error, pending: error === 'unavailable' ? command : null });
      }
    }
    async function start(product = '', clientId = '', sourceRevision: number | null = null) {
      if (store.busy()) return;
      const operationId = crypto.randomUUID();
      const body = { operationId, newProduct: !product, product, clientId, sourceRevision };
      await send({ path, body, next: operationId });
    }
    async function decide(action: Action, reason: string, proof: Proof) {
      const setup = store.setup();
      const decision = setup?.review?.decision;
      if (!setup || !decision || store.busy()) return;
      ++request;
      patchState(store, { busy: true, error: '' });
      const operationId = crypto.randomUUID();
      const intent = await digest(['publishing', decision.id, action, decision.digest, reason.trim()]);
      try {
        await session.stepUp(proof.password, proof.code, grants[action], operationId, intent);
      } catch (e) {
        patchState(store, { busy: false, error: failure(e) });
        return;
      }
      await send({
        path: 'registration-drafts/' + decision.id + '/' + action,
        body: { operationId, digest: decision.digest, reason },
        next: action === 'cancel' || action === 'return' ? '' : setup.id,
      });
    }
    async function finish(reason?: string, destinationVersion?: string) {
      const setup = store.setup();
      if (!setup || store.busy()) return;
      const body = { operationId: crypto.randomUUID(), reason, version: setup.version, destinationVersion };
      return send({
        path: path + '/' + setup.id + (reason ? '/submit' : '/discard'),
        body,
        next: reason ? setup.id : '',
      });
    }
    return { load, start, decide, finish, send };
  }),
  withMethods((store, api = inject(AdminApi), session = inject(Session)) => {
    let timer = 0;
    let inFlight: Promise<boolean> | undefined;
    let retry: { operationId: string; fields: Fields; step: number; version: number } | undefined;
    async function write() {
      const setup = store.setup();
      if (!setup || setup.review || !store.dirty()) return true;
      if (!validDays(setup.fields.invitationDays)) {
        patchState(store, { error: 'invitationDays' });
        return false;
      }
      const body = retry ?? {
        operationId: crypto.randomUUID(),
        fields: setup.fields,
        step: setup.step,
        version: setup.version,
      };
      patchState(store, { saving: true, error: '' });
      try {
        const saved = await api.request<{ operationId: string }>(path + '/' + setup.id, body, 'PATCH');
        if (saved.operationId !== body.operationId) throw new Error();
        const latest = store.setup();
        if (!latest || latest.id !== setup.id) return false;
        const dirty = latest.fields !== body.fields || latest.step !== body.step;
        retry = undefined;
        patchState(store, {
          setup: { ...latest, version: body.version + 1, updatedAt: new Date().toISOString() },
          dirty,
        });
        return true;
      } catch (e) {
        const error = failure(e);
        if (e instanceof RequestFailure && e.status === 401) session.expire();
        retry = error === 'unavailable' ? body : undefined;
        patchState(store, { error });
        if (error === 'conflict') {
          const conflict = await api.request<Setup>(path + '/' + setup.id).catch(() => null);
          patchState(store, { conflict, error });
        }
        return false;
      } finally {
        patchState(store, { saving: false });
      }
    }
    async function flush(): Promise<boolean> {
      window.clearTimeout(timer);
      if (store.conflict()) return false;
      while (store.dirty()) {
        const setup = store.setup();
        if (setup?.step === 1 && nameProblem(setup.fields)) return false;
        inFlight ??= write().finally(() => {
          inFlight = undefined;
        });
        if (!(await inFlight)) return false;
      }
      return true;
    }
    function update(change: Partial<Fields>, step?: number) {
      const setup = store.setup();
      if (!setup || setup.review || store.busy()) return;
      patchState(store, {
        setup: { ...setup, step: step ?? setup.step, fields: { ...setup.fields, ...change } },
        dirty: true,
        error: store.conflict() ? 'conflict' : '',
      });
      window.clearTimeout(timer);
      timer = window.setTimeout(() => void flush(), 450);
    }
    async function exit() {
      if (await flush()) await store.load();
    }
    async function discard() {
      window.clearTimeout(timer);
      if (inFlight) await inFlight;
      retry = undefined;
      await store.finish();
    }
    return { update, flush, exit, discard };
  }),
);
