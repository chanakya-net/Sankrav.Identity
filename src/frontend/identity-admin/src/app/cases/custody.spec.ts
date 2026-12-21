import { TestBed } from '@angular/core/testing';
import { describe, it, expect, vi } from 'vitest';
import { AdminApi, RequestFailure } from '../core/contracts';
import { Session } from '../core/session';
import { canAuthorize } from './custody-panel';
import { CustodyStore, intent, type Target } from './custody.store';
import type { CaseDetail } from './cases.store';

function setup() {
  const api = { request: vi.fn() };
  const session = { stepUp: vi.fn() };
  TestBed.configureTestingModule({
    providers: [CustodyStore, { provide: AdminApi, useValue: api }, { provide: Session, useValue: session }],
  });
  const target: Target = { action: 'delivered', id: crypto.randomUUID(), version: 3, destination: crypto.randomUUID() };
  return { store: TestBed.inject(CustodyStore), api, session, target };
}

describe('Case custody', () => {
  it('binds the notice destination, version, outcome and external reference to fresh MFA', async () => {
    const { target } = setup();
    const hash = await intent(target, 'evidence');
    expect(await intent(target, 'other')).not.toBe(hash);
    expect(await intent({ ...target, version: 4 }, 'evidence')).not.toBe(hash);
    expect(await intent({ ...target, action: 'failed' }, 'evidence')).not.toBe(hash);
    expect(await intent({ ...target, destination: crypto.randomUUID() }, 'evidence')).not.toBe(hash);
  });

  it('resends only an uncertain result and reuses its operation ID', async () => {
    const { store, api, session, target } = setup();
    api.request.mockRejectedValueOnce(new RequestFailure(503)).mockResolvedValueOnce({ id: target.id });
    await store.submit(target, 'receipt', 'password', '000000');
    expect(store.error()).toBe('unavailable');
    await store.retryLast();
    expect(session.stepUp).toHaveBeenCalledTimes(1);
    expect(api.request.mock.calls[1]).toEqual(api.request.mock.calls[0]);
    expect(store.completed()).toBe(target.id);
  });

  it('keeps a stale case out of retry and separates opening a review from actual closure', async () => {
    const { store, api, session, target } = setup();
    api.request.mockRejectedValueOnce(new RequestFailure(409));
    await store.submit({ id: target.id, action: 'closure', version: 1 }, 'REF-123', 'password', '000000');
    expect(api.request.mock.calls[0][0]).toBe('users/' + target.id + '/deletion-review');
    expect(session.stepUp.mock.calls[0][2]).toBe('users.close');
    expect(store.retry()).toBeNull();
    expect(store.error()).toBe('conflict');
  });

  it('requires verified delivery to all destinations and completed product reviews', () => {
    const detail = {
      state: 'approved',
      notices: [{ evidenceAt: 'verified' }],
      dependencies: [{ status: 'Ready' }],
    } as CaseDetail;
    expect(canAuthorize(detail)).toBe(true);
    expect(canAuthorize({ ...detail, notices: [] })).toBe(false);
    expect(canAuthorize({ ...detail, state: 'pending' })).toBe(false);
    expect(canAuthorize({ ...detail, authorizedUntil: 'issued' })).toBe(false);
    detail.dependencies[0].status = 'Pending';
    expect(canAuthorize(detail)).toBe(false);
  });
});
