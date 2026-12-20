import { TestBed } from '@angular/core/testing';
import { describe, it, expect, vi } from 'vitest';
import { AdminApi, RequestFailure, type Account, type DirectoryPage, type Transition } from '../core/contracts';
import { Session } from '../core/session';
import { DirectoryStore } from './directory.store';
import { DirectoryService } from './directory.service';
import { Transitions } from './transition.service';

const account: Account = {
  id: 'a',
  name: 'Operator sample',
  contact: 'a***@example.test',
  contacts: [],
  state: 'active',
  revision: 2,
  products: ['retail'],
  sessions: 2,
};
const command: Transition = { action: 'disable', operationId: 'x', id: 'a', revision: 2, reason: 'Review' };
const page: DirectoryPage = { items: [account], counts: { all: 1, active: 1 } };
function setup() {
  const api = { search: vi.fn().mockResolvedValue(page), transition: vi.fn(), receipt: vi.fn() };
  const session = { expire: vi.fn() };
  TestBed.configureTestingModule({
    providers: [
      DirectoryStore,
      DirectoryService,
      Transitions,
      { provide: AdminApi, useValue: api },
      { provide: Session, useValue: session },
    ],
  });
  const directory = TestBed.inject(DirectoryService);
  return { directory, api, session, store: directory.store, changes: TestBed.inject(Transitions) };
}

describe('Scoped operator directory', () => {
  it('keeps stable selection and drops a stale search', async () => {
    const { api, store, directory } = setup();
    const earlier = Promise.withResolvers<DirectoryPage>();
    api.search.mockReturnValueOnce(earlier.promise);
    const pending = directory.load();
    await directory.load();
    earlier.resolve({ items: [] });
    await pending;
    expect(store.person()?.id).toBe('a');
    expect(store.filters().map((f) => f.key)).toEqual(['all', 'active', 'disabled']);
  });
  it('clears private results on loss of permission', async () => {
    const { api, session, store, directory } = setup();
    await directory.load();
    api.search.mockRejectedValueOnce(new RequestFailure(403));
    await directory.load();
    expect(session.expire).toHaveBeenCalledOnce();
    expect(store.person()).toBeUndefined();
  });
  it('does not present an outage as empty data', async () => {
    const { api, store, directory } = setup();
    api.search.mockRejectedValueOnce(new RequestFailure(503));
    await directory.load();
    expect(store.problem()).toContain('could not be checked');
    await directory.load();
    expect(store.problem()).toBe('');
  });
  it('prevents double submission and reconciles an uncertain response by operation id', async () => {
    const { api, changes, store } = setup();
    api.transition.mockRejectedValue(new Error('Timeout'));
    await Promise.all([changes.resolve(command, false), changes.resolve(command, false)]);
    expect(store.uncertain()).toEqual(command);
    expect(store.locked()).toBe(true);
    api.receipt.mockResolvedValue({
      operationId: 'x',
      account: { ...account, state: 'disabled', revision: 3 },
      delivery: 'pending',
    });
    await changes.resolve(command, true);
    expect(api.receipt).toHaveBeenCalledWith('x');
    expect(store.uncertain()).toBeNull();
    expect(store.notice()).toContain('pending');
    expect(api.transition).toHaveBeenCalledOnce();
  });
  it('rejects evidence for a different account', async () => {
    const { api, store, changes } = setup();
    api.transition.mockResolvedValue({
      operationId: 'x',
      account: { ...account, id: 'b', state: 'disabled', revision: 3 },
      delivery: 'none',
    });
    await changes.resolve(command, false);
    expect(store.locked()).toBe(true);
  });
  it('forces a review after optimistic concurrency conflict', async () => {
    const { api, store, changes } = setup();
    api.transition.mockRejectedValue(new RequestFailure(409));
    await changes.resolve(command, false);
    expect(store.notice()).toContain('not applied');
    expect(store.uncertain()).toBeNull();
  });
});
