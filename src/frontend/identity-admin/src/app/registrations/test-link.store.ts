import { inject } from '@angular/core';
import { patchState, signalStore, withMethods, withState } from '@ngrx/signals';
import { AdminApi, RequestFailure } from '../core/contracts';
import { Session } from '../core/session';
import { DraftsStore } from './drafts.store';

interface LinkState {
  url: string;
  busy: boolean;
  failed: boolean;
}
const initial: LinkState = { url: '', busy: false, failed: false };

/** Holds the one-time test link only while its panel is open. */
export const TestLinkStore = signalStore(
  withState(initial),
  withMethods((store, api = inject(AdminApi), session = inject(Session), drafts = inject(DraftsStore)) => ({
    async start(setup: string, submission: string) {
      if (store.busy()) return;
      patchState(store, { ...initial, busy: true });
      try {
        const { url } = await api.request<{ url: string }>('registration-drafts/' + submission + '/test-sign-in', {});
        // A quiet load keeps this panel, and its link, on the page.
        await drafts.load(setup, true);
        patchState(store, { url, busy: false });
      } catch (e) {
        patchState(store, { busy: false, failed: true });
        if (e instanceof RequestFailure && e.status === 401) session.expire();
      }
    },
  })),
);
