import { inject } from '@angular/core';
import { patchState, signalStore, withMethods, withState } from '@ngrx/signals';
import { AdminApi, RequestFailure } from '../core/contracts';
import { Session } from '../core/session';

export interface Registration {
  ApplicationId: string;
  ClientId: string;
  Product: string;
  Platform: string;
  Environment: string;
  ClientType: string;
  DisplayName: string;
  RedirectUris: string[];
  LogoutUris: string[];
  BackchannelLogoutUri: string;
  EventEndpointUri: string;
  Scopes: string[];
  KeyReferences: string[];
  Owner: string;
  Disabled: boolean;
  UpdatedBy: string;
  SharedDeviceDefault: boolean;
}

export interface Draft {
  id: string;
  clientId: string;
  product: string;
  baseRevision: number;
  registration: Registration;
  candidateDigest: string;
  approved: boolean;
  verifiedAt: string | null;
  published: boolean;
}

export interface Revision {
  revision: number;
  candidate: Registration;
  activeRevision: number;
  recordedAt: string;
}

interface State {
  items: Draft[];
  history: Revision[];
  busy: boolean;
  error: string;
  notice: string;
}

const initial: State = { items: [], history: [], busy: false, error: '', notice: '' };

export const DraftsStore = signalStore(
  withState(initial),
  withMethods((store, api = inject(AdminApi), session = inject(Session)) => {
    function failure(e: unknown) {
      if (e instanceof RequestFailure && e.status === 401) session.expire();
      else patchState(store, { error: 'Could not confirm registration change. Refresh before retrying.' });
    }
    async function load() {
      patchState(store, { busy: true, error: '' });
      try {
        const result = await api.request<{ items: Draft[] }>('registration-drafts');
        patchState(store, { items: result.items });
      } catch (e) {
        failure(e);
      } finally {
        patchState(store, { busy: false });
      }
    }
    async function propose(registration: Registration, baseRevision: number, reason: string) {
      if (store.busy()) return;
      patchState(store, { busy: true, error: '', notice: '' });
      try {
        await api.request('registration-drafts', {
          registration,
          baseRevision,
          reason,
          operationId: crypto.randomUUID(),
        });
        patchState(store, { notice: 'Draft recorded for independent review.' });
        await load();
      } catch (e) {
        failure(e);
      } finally {
        patchState(store, { busy: false });
      }
    }
    async function loadHistory(clientId: string) {
      if (store.busy()) return;
      patchState(store, { busy: true, history: [], error: '' });
      try {
        const result = await api.request<{ items: Revision[] }>(
          'applications/' + encodeURIComponent(clientId) + '/revisions',
        );
        patchState(store, { history: result.items });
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
        await session.stepUp(password, code, 'applications.approve', operationId, id + '|' + reason.trim());
        await api.request('registration-drafts/' + id + '/approve', { operationId, reason });
        patchState(store, { notice: 'Approved for deployment verification and publication.' });
        await load();
      } catch (e) {
        failure(e);
      } finally {
        patchState(store, { busy: false });
      }
    }
    return { load, propose, approve, loadHistory };
  }),
);
