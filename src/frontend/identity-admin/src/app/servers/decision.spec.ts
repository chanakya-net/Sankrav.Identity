import { TestBed } from '@angular/core/testing';
import { describe, expect, it, vi } from 'vitest';
import { AdminApi, RequestFailure } from '../core/contracts';
import { Session } from '../core/session';
import { type Choice, decision, decisionIntent, ready, reviewer } from './decision';
import { DecisionStore } from './decision.store';
import type { Request } from './server';

function setup() {
  const api = { request: vi.fn() };
  const operator = {
    name: 'verifier',
    environment: 'test',
    csrf: 'token',
    grants: ['applications.approve', 'applications.read'],
    productScopes: ['*'],
  };
  const session = { current: () => operator, stepUp: vi.fn(), expire: vi.fn() };
  TestBed.configureTestingModule({
    providers: [DecisionStore, { provide: AdminApi, useValue: api }, { provide: Session, useValue: session }],
  });
  const request: Request = {
    id: 'ref',
    state: 'pending',
    mine: false,
    reviewing: false,
    requestedBy: 'operator',
    reviewer: null,
    workload: 'inventory',
    owner: 'Sales',
    certificate: 'AB'.repeat(32),
    requestedAt: new Date().toISOString(),
    publicOrigin: 'https://app.sankrav.test',
    receiverOrigin: 'https://internal.sankrav.test',
    seen: true,
    check: 'ready',
    checkedAt: new Date().toISOString(),
    publicAddresses: ['192.0.2.2'],
    approvedAddresses: ['10.0.0.2'],
  };
  const choice: Choice = { request, action: 'approve' };
  return { store: TestBed.inject(DecisionStore), api, operator, session, request, choice };
}
describe('Independent server verification', () => {
  it('permits only a different global operator with approval and read access', () => {
    const { operator, request } = setup();
    expect(reviewer(operator, request)).toBe(true);
    expect(reviewer({ ...operator, productScopes: ['inventory'] }, request)).toBeFalsy();
    expect(reviewer({ ...operator, grants: ['applications.manage', 'applications.read'] }, request)).toBeFalsy();
    expect(reviewer(operator, { ...request, mine: true })).toBeFalsy();
    expect(reviewer(operator, { ...request, reviewing: true })).toBeFalsy();
    expect(reviewer(operator, { ...request, state: 'declined' })).toBeFalsy();
  });
  it('blocks approval without both checks but still allows rejection', async () => {
    const { store, session, request, api, choice } = setup();
    expect(ready({ ...request, approvedAddresses: [] })).toBe(false);
    expect(ready({ ...request, seen: false })).toBe(false);
    request.check = 'network';
    await store.submit(choice, 'record-01', 'pw', '123456');
    expect(session.stepUp).not.toHaveBeenCalled();
    api.request
      .mockImplementationOnce(async (_, body) => ({ operationId: body.operationId }))
      .mockResolvedValueOnce({ status: 'declined' });
    expect(await store.submit({ ...choice, action: 'reject' }, 'record-02', 'pw', '234567')).toBe('declined');
    expect(api.request.mock.calls[0][1]).toMatchObject({
      publicAddresses: [],
      approvedAddresses: [],
      action: 'reject',
    });
  });
  it('binds the evidence, both address sets and decision to a single request', async () => {
    const { choice } = setup();
    const body = decision(choice, 'record-01');
    const intent = await decisionIntent('ref', body);
    expect(await decisionIntent('other', body)).not.toBe(intent);
    expect(await decisionIntent('ref', { ...body, originIps: ['192.0.2.2'] })).not.toBe(intent);
    expect(await decisionIntent('ref', { ...body, action: 'reject' })).not.toBe(intent);
    expect(await decisionIntent('ref', { ...body, evidence: 'record-02' })).not.toBe(intent);
    expect(await decisionIntent('ref', { ...body, publicAddresses: ['192.0.2.3'] })).not.toBe(intent);
    expect(await decisionIntent('ref', { ...body, approvedAddresses: ['10.0.0.3'] })).not.toBe(intent);
  });
  it('replays only an uncertain submission and resumes status checks without a second write', async () => {
    const { store, api, session, choice } = setup();
    api.request.mockRejectedValueOnce(new Error('timeout'));
    await store.submit(choice, 'record-01', 'pw', '123456');
    const original = api.request.mock.calls[0][1];
    expect(session.stepUp).toHaveBeenCalledWith(
      'pw',
      '123456',
      'applications.approve',
      original.operationId,
      await decisionIntent('ref', original),
    );
    api.request
      .mockResolvedValueOnce({ operationId: original.operationId })
      .mockRejectedValueOnce(new RequestFailure(503));
    await store.retryLast('ref');
    expect(api.request.mock.calls[1][1]).toEqual(original);
    expect(store.polling()).toBe(true);
    api.request.mockResolvedValueOnce({ status: 'approved' });
    expect(await store.retryLast('ref')).toBe('approved');
    expect(api.request.mock.calls[3]).toEqual(['servers/decisions/' + original.operationId]);
    expect(session.stepUp).toHaveBeenCalledTimes(1);
  });
  it('requires a new review after DNS changes during execution', async () => {
    const { store, api, choice } = setup();
    api.request
      .mockImplementationOnce(async (_, body) => ({ operationId: body.operationId }))
      .mockResolvedValueOnce({ status: 'failed', error: 'addresses' });
    await store.submit(choice, 'record-01', 'pw', '123456');
    expect(store.error()).toBe('addresses');
    expect(store.retry()).toBeNull();
    expect(store.terminal()).toBe(true);
    await store.submit(choice, 'record-02', 'pw', '123456');
    expect(api.request).toHaveBeenCalledTimes(2);
  });
});

describe('Server decision authentication and retries', () => {
  it.each([
    [400, 'credentials'],
    [403, 'credentials'],
    [429, 'rateLimit'],
  ] as const)('keeps a %i step-up failure editable before issuing a decision', async (status, error) => {
    const { store, api, session, choice } = setup();
    session.stepUp.mockRejectedValueOnce(new RequestFailure(status));
    await store.submit(choice, 'record-01', 'pw', '123456');
    expect(store.error()).toBe(error);
    expect(store.terminal()).toBe(false);
    expect(api.request).not.toHaveBeenCalled();
    api.request
      .mockImplementationOnce(async (_, body) => ({ operationId: body.operationId }))
      .mockResolvedValueOnce({ status: 'approved' });
    expect(await store.submit(choice, 'record-01', 'pw', '234567')).toBe('approved');
  });
  it.each([403, 404, 409, 422])('blocks resubmission after terminal decision lookup %i', async (status) => {
    const { store, api, session, choice } = setup();
    api.request
      .mockImplementationOnce(async (_, body) => ({ operationId: body.operationId }))
      .mockRejectedValueOnce(new RequestFailure(status));
    await store.submit(choice, 'record-01', 'pw', '123456');
    expect(store.terminal()).toBe(true);
    expect(store.retry()).toBeNull();
    await store.submit(choice, 'record-01', 'pw', '234567');
    await store.retryLast('ref');
    expect(api.request).toHaveBeenCalledTimes(2);
    expect(session.stepUp).toHaveBeenCalledTimes(1);
  });
  it('resumes the same decision lookup after rate limiting', async () => {
    const { store, api, session, choice } = setup();
    api.request
      .mockImplementationOnce(async (_, body) => ({ operationId: body.operationId }))
      .mockRejectedValueOnce(new RequestFailure(429));
    await store.submit(choice, 'record-01', 'pw', '123456');
    expect(store.error()).toBe('rateLimit');
    expect(store.polling()).toBe(true);
    await store.submit(choice, 'record-01', 'pw', '234567');
    api.request.mockResolvedValueOnce({ status: 'approved' });
    expect(await store.retryLast('ref')).toBe('approved');
    expect(api.request.mock.calls[2]).toEqual(api.request.mock.calls[1]);
    expect(session.stepUp).toHaveBeenCalledTimes(1);
  });
});
