import { displayRow } from '../core/labels';
import { inject } from '@angular/core';
import { signalStore, withState, withMethods, patchState } from '@ngrx/signals';
import { AdminApi, RequestFailure, type Listing, type Workspace, type Change } from '../core/contracts';
import { workspaceIntent } from '../core/command-intent';
import { Session } from '../core/session';

interface State {
  page: Listing;
  busy: boolean;
  error: string;
  notice: string;
  pending: Change | null;
}
const initial: State = {
  page: { items: [] },
  busy: false,
  error: '',
  notice: '',
  pending: null,
};

export const RecordsStore = signalStore(
  withState(initial),
  withMethods((store, api = inject(AdminApi), session = inject(Session)) => {
    let epoch = 0;
    async function load(key: Workspace, cursor?: string, notice = '') {
      const request = ++epoch;
      patchState(store, { ...initial, busy: true, notice });
      try {
        const page = await api.list(key, cursor);
        if (!Array.isArray(page.items)) throw new Error();
        if (request === epoch)
          patchState(store, { page: { ...page, items: page.items.map((row) => displayRow(key, row)) } });
      } catch (e) {
        if (request !== epoch) return;
        if (e instanceof RequestFailure && [401, 403].includes(e.status)) session.expire();
        else patchState(store, { error: 'Could not load records. Try again.' });
      } finally {
        if (request === epoch) patchState(store, { busy: false });
      }
    }
    async function update(key: Workspace, change: Change, proof?: { password: string; code: string }) {
      if (store.busy()) return;
      const request = ++epoch;
      patchState(store, { busy: true, notice: '' });
      try {
        if (proof) {
          await session.stepUp(
            proof.password,
            proof.code,
            key + '.manage',
            change.operationId,
            await workspaceIntent(key, change),
          );
        }
        const receipt = await api.update(key, change);
        if (epoch !== request) return;
        if (receipt?.operationId !== change.operationId) throw new Error();
        const message =
          change.action === 'replay'
            ? 'Replay queued for ' + String(Number(change.to) - Number(change.from) + 1) + ' events.'
            : 'Change recorded.';
        await load(key, undefined, message);
      } catch (e) {
        if (request !== epoch) return;
        if (e instanceof RequestFailure && e.status === 401) {
          session.expire();
          return;
        }
        if (e instanceof RequestFailure && [400, 403, 409, 422].includes(e.status)) {
          const message =
            e.status === 403
              ? 'Sign out and sign in with a new authenticator code before making this change.'
              : 'The change was not applied. Check the current state and try again.';
          await load(key, undefined, message);
        } else {
          patchState(store, {
            pending: change,
            notice: 'We could not confirm the result. Retry this request or check the audit log.',
          });
        }
      } finally {
        if (epoch === request) patchState(store, { busy: false });
      }
    }
    return {
      load,
      update,
      cancel() {
        ++epoch;
      },
    };
  }),
);
