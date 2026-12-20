import { inject } from '@angular/core';
import { signalStore, withState, withMethods, patchState } from '@ngrx/signals';
import { AdminApi, type Change } from '../core/contracts';

interface ReplayPreview {
  id: string;
  from: number;
  to: number;
  eligible: number;
  complete: boolean;
}
interface ReviewState {
  preview: ReplayPreview | null;
  busy: boolean;
  problem: boolean;
}
const initial: ReviewState = { preview: null, busy: false, problem: false };
export const ReplayReviewStore = signalStore(
  withState(initial),
  withMethods((store, api = inject(AdminApi)) => {
    let epoch = 0;
    return {
      async review(command: Change) {
        if (!command.from || !command.to || !command.id.startsWith('product_events:') || store.busy()) return;
        const request = ++epoch;
        patchState(store, { ...initial, busy: true });
        try {
          const response = await api.request<{ eligible: number; complete: boolean }>('events/replay-review', {
            product: command.id.slice('product_events:'.length),
            from: command.from,
            to: command.to,
          });
          if (request === epoch) {
            patchState(store, { preview: { id: command.id, from: command.from, to: command.to, ...response } });
          }
        } catch {
          if (request === epoch) patchState(store, { problem: true });
        } finally {
          if (request === epoch) patchState(store, { busy: false });
        }
      },
      matches(command: Change) {
        const preview = store.preview();
        return (
          preview?.complete === true &&
          preview.id === command.id &&
          preview.from === command.from &&
          preview.to === command.to
        );
      },
      clear() {
        ++epoch;
        patchState(store, initial);
      },
    };
  }),
);
