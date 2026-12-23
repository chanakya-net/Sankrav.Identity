import { describe, it, expect, vi } from 'vitest';
import { TestBed } from '@angular/core/testing';
import { DraftsStore } from './drafts.store';
import { AdminApi, RequestFailure } from '../core/contracts';
import { Session } from '../core/session';
import {
  actionOptions,
  canTestSignIn,
  issue,
  stepFor,
  validDays,
  receiverImpact,
  editableRevision,
  type Setup,
  stateTone,
} from './publishing';

function setup() {
  const api = { request: vi.fn() };
  const session = { current: () => ({ id: 'operator' }), expire: vi.fn(), stepUp: vi.fn() };
  TestBed.configureTestingModule({
    providers: [DraftsStore, { provide: AdminApi, useValue: api }, { provide: Session, useValue: session }],
  });
  const draft = {
    id: 'draft',
    fields: {
      displayName: '',
      product: '',
      clientId: '',
      invitationDays: 7,
      publicOrigin: 'https://product.test',
      callbackPath: '/callback',
      logoutPath: '/logout',
    },
    step: 2,
    version: 1,
    mine: true,
  } as Setup;
  api.request.mockResolvedValueOnce({}).mockResolvedValueOnce(draft);
  return { store: TestBed.inject(DraftsStore), api, session, draft };
}

describe('Application publishing', () => {
  it('keeps invalid identifiers local and saves the corrected draft without an approved server', async () => {
    const { store, api } = setup();
    await store.load('draft');
    store.update({ displayName: 'Sankrav\tRetail' }, 1);
    expect(await store.flush()).toBe(false);
    store.update({ displayName: 'Sa', product: 'Retail', clientId: 'Retail-web-local' }, 1);
    expect(await store.flush()).toBe(false);
    store.update({ product: 'retail', clientId: 'retail_web' });
    expect(await store.flush()).toBe(false);
    expect(api.request).toHaveBeenCalledTimes(2);
    expect(store.error()).toBe('');
    expect(store.dirty()).toBe(true);
    api.request.mockImplementation(async (_, body) => ({ operationId: body.operationId }));
    store.update({ clientId: 'retail-web-local' });
    expect(await store.flush()).toBe(true);
    expect(store.dirty()).toBe(false);
    const fields = api.request.mock.calls[2][1].fields;
    expect(issue(fields, 1)).toBe('workload');
    for (const product of ['admin', 'licensing', 'licensing-admin']) {
      expect(issue({ ...fields, product }, 1)).toBe('reservedProduct');
    }
    store.update({ product: '', clientId: '' });
    expect(await store.flush()).toBe(true);
    expect(issue(api.request.mock.calls[3][1].fields, 1)).toBe('product');
  });
  it('replays a failed save before writing newer changes', async () => {
    const { store, api } = setup();
    await store.load('draft');
    api.request.mockRejectedValueOnce(new Error('timeout'));
    store.update({ displayName: 'Inventory' });
    expect(await store.flush()).toBe(false);
    const retry = api.request.mock.calls[2][1];
    api.request.mockImplementation(async (_, body) => ({ operationId: body.operationId }));
    store.update({ displayName: 'New inventory' });
    expect(await store.flush()).toBe(true);
    expect(api.request.mock.calls[3][1]).toEqual(retry);
    expect(api.request.mock.calls[4][1].fields.displayName).toBe('New inventory');
    expect(store.setup()?.version).toBe(3);
    expect(store.dirty()).toBe(false);
  });
  it('keeps unsaved edits alongside the saved copy after a version conflict', async () => {
    const { store, api, draft } = setup();
    await store.load('draft');
    api.request.mockRejectedValueOnce(new RequestFailure(409)).mockResolvedValueOnce({ ...draft, version: 2 });
    store.update({ displayName: 'Unsaved' });
    expect(await store.flush()).toBe(false);
    expect(store.conflict()?.version).toBe(2);
    expect(store.setup()?.fields.displayName).toBe('Unsaved');
    store.update({ displayName: 'Still editing' });
    expect(store.error()).toBe('conflict');
    expect(store.conflict()?.version).toBe(2);
    expect(await store.flush()).toBe(false);
    expect(api.request).toHaveBeenCalledTimes(4);
  });
});
describe('Publishing actions', () => {
  it('keeps approval, activation, release of hold and live status distinct', () => {
    const { draft } = setup();
    const decision = {
      id: 'draft',
      digest: 'test',
      reason: 'test request',
      approvalReason: null,
      approvedAt: null,
      submittedAt: 'test',
      releaseAt: null,
      approvalExpires: null,
      evidenceExpires: null,
      failure: null,
      proposer: 'operator',
      approver: null,
      issuer: 'https://issuer.test',
      owner: 'team',
      destinationVersion: 'test',
      fresh: true,
      evidence: 'attestation',
    };
    const proposed = { ...draft, review: { decision: { ...decision, state: 'submitted' }, operations: [] } };
    expect(actionOptions(proposed)).toEqual(['cancel']);
    const review = { ...proposed, mine: false };
    expect(actionOptions(review)).toEqual(['approve', 'return']);
    for (const state of ['approved', 'verified']) {
      const checked = { ...review, review: { decision: { ...decision, state }, operations: [] } };
      expect(actionOptions(checked)).toEqual(['publish', 'return']);
    }
    const ready = { ...review, review: { decision: { ...decision, state: 'published' }, operations: [] } };
    expect(actionOptions(ready)).toEqual(['activate', 'return']);
    expect(stepFor(ready)).toBe(8);
    expect(actionOptions({ ...ready, current: { held: true, revision: 1, disabled: false } })).toEqual([
      'recover',
      'return',
    ]);
    expect(actionOptions({ ...ready, closed: true })).toEqual([]);
    for (const state of ['submitted', 'approved', 'verified', 'published']) {
      const stale = { ...review, review: { decision: { ...decision, state, fresh: false }, operations: [] } };
      expect(actionOptions(stale)).toEqual(['return']);
    }
    const current = { held: false, disabled: false, revision: 1 };
    const applying = {
      ...review,
      closed: true,
      current,
      review: { decision: { ...decision, state: 'applying' }, operations: [] },
    };
    expect(editableRevision(applying)).toBeFalsy();
    const live = { ...applying, review: { decision: { ...decision, state: 'live' }, operations: [] } };
    expect(editableRevision(live)).toEqual(current);
    expect(canTestSignIn({ ...applying, baseRevision: 0 })).toBe(true);
    expect(canTestSignIn({ ...applying, baseRevision: 1 })).toBe(false);
    expect(canTestSignIn({ ...live, baseRevision: 0 })).toBe(false);
  });
});
describe('Publishing status and routing', () => {
  it('highlights only states that need attention or are finished', () => {
    expect(['live', 'held', 'failed', 'expired'].map(stateTone)).toEqual(['good', 'bad', 'bad', 'bad']);
    expect(['submitted', 'approved', 'published', 'applying'].map(stateTone)).toEqual(Array(4).fill('waiting'));
    expect(stateTone('editing')).toBe('');
  });
  it('preserves decision errors while polling and refreshes the index when a registration closes', async () => {
    const { store, api, draft } = setup();
    await store.load('draft');
    api.request.mockRejectedValueOnce(new RequestFailure(403));
    await store.send({ path: 'registration-drafts/test/approve', body: { operationId: 'retry' }, next: 'draft' });
    expect(store.error()).toBe('denied');
    api.request
      .mockResolvedValueOnce({ ...draft, closed: true })
      .mockResolvedValueOnce({ products: [{ product: 'inventory' }] });
    await store.load('draft', true);
    expect(store.error()).toBe('denied');
    expect(store.index()?.products[0].product).toBe('inventory');
    api.request.mockResolvedValueOnce({});
    await store.load();
    expect(store.error()).toBe('');
  });
  it('shows the exact impact of a receiver change without overwriting sibling paths', () => {
    const { draft } = setup();
    const fields = { ...draft.fields, receiver: 'https://new.test', eventPath: '/events', clientId: 'mine' };
    const policy = {
      product: 'inventory',
      clients: ['mine', 'sibling'],
      workload: 'server',
      eventEndpoint: 'https://old.test/events',
      backchannels: ['https://old.test/logout', 'https://old.test/other/logout'],
    };
    expect(receiverImpact(policy, fields)).toEqual([
      { name: 'sibling', current: 'https://old.test/other/logout', next: 'https://new.test/other/logout' },
    ]);
    expect(receiverImpact(policy, { ...fields, receiver: 'https://old.test' })).toEqual([]);
  });
  it('rejects invalid invitation lifetimes and mismatched routes', () => {
    const { draft } = setup();
    expect([0, 1, 1.5, 7, 30, 31, NaN].map(validDays)).toEqual([false, true, false, true, true, false, false]);
    const target = {
      origins: ['https://product.test'],
      owner: 'team',
      workload: 'server',
      receiver: '',
      version: '',
      evidence: '',
      expires: '',
    };
    expect(issue(draft.fields, 2, target)).toBe('');
    expect(issue({ ...draft.fields, publicOrigin: 'https://other.test' }, 2, target)).toBe('publicOrigin');
    expect(issue({ ...draft.fields, callbackPath: '//other' }, 2, target)).toBe('callbackPath');
    expect(issue({ ...draft.fields, logoutPath: '/callback' }, 2, target)).toBe('logoutPath');
  });
});
