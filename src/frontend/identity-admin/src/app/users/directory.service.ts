import { DestroyRef, inject, Injectable } from '@angular/core';
import { AdminApi, RequestFailure, type AccountState } from '../core/contracts';
import { Session } from '../core/session';
import { DirectoryStore } from './directory.store';

@Injectable()
export class DirectoryService {
  readonly store = inject(DirectoryStore);
  private readonly api = inject(AdminApi);
  private readonly session = inject(Session);
  private epoch = 0;
  private timer?: number;
  private cursor?: string;
  prior: (string | undefined)[] = [];
  constructor() {
    inject(DestroyRef).onDestroy(() => {
      ++this.epoch;
      window.clearTimeout(this.timer);
    });
    void this.load();
  }
  filter(query: string, state: AccountState | 'all' = this.store.status(), delay = 240) {
    if (this.store.locked()) return;
    ++this.epoch;
    window.clearTimeout(this.timer);
    this.store.update({
      query,
      status: state,
      page: { items: [] },
      selected: '',
      notice: '',
      problem: '',
      loading: true,
    });
    this.prior = [];
    this.cursor = undefined;
    this.timer = window.setTimeout(() => void this.load(), delay);
  }
  next(cursor: string) {
    this.prior.push(this.cursor);
    this.cursor = cursor;
    void this.load();
  }
  previous() {
    this.cursor = this.prior.pop();
    void this.load();
  }
  reload() {
    this.store.update({ status: 'all' });
    this.prior = [];
    this.cursor = undefined;
    void this.load();
  }
  async load() {
    const req = ++this.epoch;
    this.store.update({ loading: true, problem: '', page: { items: [] } });
    try {
      const page = await this.api.search(this.store.query().trim(), this.store.status(), this.cursor);
      if (!Array.isArray(page.items)) throw new Error();
      if (req === this.epoch) this.store.replace(page);
    } catch (e) {
      if (req !== this.epoch) return;
      if (e instanceof RequestFailure && [401, 403].includes(e.status)) {
        this.session.expire();
        return;
      }
      this.store.update({ problem: 'The directory could not be checked. Try again.', loading: false });
    }
  }
}
