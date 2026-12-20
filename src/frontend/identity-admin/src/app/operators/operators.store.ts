import { inject } from '@angular/core';
import { patchState, signalStore, withMethods, withState } from '@ngrx/signals';
import { AdminApi, RequestFailure } from '../core/contracts';
import { Session } from '../core/session';

export interface OperatorRow {
  id: string;
  name: string;
  version: string;
  state: string;
  protectedOperator: boolean;
  grants: string[];
  productScopes: string[];
}

export interface Proposal {
  id: string;
  target: string;
  proposer: string;
  action: string;
  grants: string[];
  productScopes: string[];
  reason: string;
  targetName: string;
  proposerName: string;
  previousGrants: string[];
  previousScopes: string[];
  administrators: number;
  stale: boolean;
}

export interface Invitation {
  id: string;
  name: string;
  proposer: string;
  proposerName: string;
  expires: string;
  approved: boolean;
}

export interface OperatorRecoveryCase {
  id: string;
  target: string;
  name: string;
  proposer: string;
  incidentRef: string;
  approved: boolean;
  stale: boolean;
}

interface State {
  operators: OperatorRow[];
  proposals: Proposal[];
  invitations: Invitation[];
  recoveryCases: OperatorRecoveryCase[];
  catalog: string[];
  next: string | null;
  busy: boolean;
  error: string;
  notice: string;
}

const initial: State = {
  operators: [],
  proposals: [],
  invitations: [],
  recoveryCases: [],
  catalog: [],
  next: null,
  busy: false,
  error: '',
  notice: '',
};

export const OperatorsStore = signalStore(
  withState(initial),
  withMethods((store, api = inject(AdminApi), session = inject(Session)) => {
    async function load(cursor?: string) {
      patchState(store, { busy: true, error: '' });
      try {
        if (session.can('operators.read')) {
          const page = await api.request<{ items: OperatorRow[]; next: string | null }>(
            'operators' + (cursor ? '?cursor=' + encodeURIComponent(cursor) : ''),
          );
          const invitations = await api.request<{ items: Invitation[] }>('operator-invitations');
          const recovery = await api.request<{ items: OperatorRecoveryCase[] }>('operator-recovery');
          patchState(store, {
            operators: page.items,
            next: page.next,
            invitations: invitations.items,
            recoveryCases: recovery.items,
          });
        }
        if (session.can('roles.read')) {
          const roles = await api.request<{ items: Proposal[]; catalog: string[] }>('roles');
          patchState(store, { proposals: roles.items, catalog: roles.catalog });
        }
      } catch (e) {
        if (e instanceof RequestFailure && e.status === 401) session.expire();
        else patchState(store, { error: 'Could not load operator records.' });
      } finally {
        patchState(store, { busy: false });
      }
    }
    async function submit(
      path: string,
      data: { operationId: string },
      grant: string,
      intent: string,
      password: string,
      code: string,
    ) {
      if (store.busy()) return;
      patchState(store, { busy: true, error: '', notice: '' });
      try {
        await session.stepUp(password, code, grant, data.operationId, intent);
        await api.request(path, data);
        patchState(store, { notice: 'Operator decision recorded.' });
        await load();
      } catch (e) {
        if (e instanceof RequestFailure && e.status === 401) session.expire();
        else patchState(store, { error: 'The change could not be confirmed. Refresh records before retrying.' });
      } finally {
        patchState(store, { busy: false });
      }
    }
    return { load, submit };
  }),
);
