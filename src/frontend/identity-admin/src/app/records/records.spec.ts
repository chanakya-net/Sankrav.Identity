import { TestBed } from '@angular/core/testing';
import { describe, it, expect, vi } from 'vitest';
import { AdminApi, RequestFailure, type Change } from '../core/contracts';
import { Session } from '../core/session';
import { RecordsStore } from './records.store';
import { publicKeyMatches } from './public-key';

function setup() {
  const api = { list: vi.fn().mockResolvedValue({ items: [] }), update: vi.fn() };
  const session = { expire: vi.fn() };
  TestBed.configureTestingModule({
    providers: [RecordsStore, { provide: AdminApi, useValue: api }, { provide: Session, useValue: session }],
  });
  return { api, session, store: TestBed.inject(RecordsStore) };
}
const cmd: Change = { id: 'sms_delivery', version: '12', operationId: 'test', action: 'disable', reason: 'Testing' };
describe('Operational changes', () => {
  it('keeps the same operation on lost replies', async () => {
    const { store, api } = setup();
    api.update.mockRejectedValueOnce(new Error('Timeout'));
    await store.update('settings', cmd);
    expect(store.pending()).toEqual(cmd);
    api.update.mockResolvedValueOnce({ operationId: cmd.operationId });
    await store.update('settings', cmd);
    expect(api.update).toHaveBeenLastCalledWith('settings', cmd);
    expect(store.pending()).toBeNull();
    expect(store.notice()).toBe('Change recorded.');
  });
  it('rejects a mismatched receipt', async () => {
    const { store, api } = setup();
    api.update.mockResolvedValueOnce({ operationId: 'other' });
    await store.update('settings', cmd);
    expect(store.pending()).toEqual(cmd);
  });
  it('reloads on a stale version without replaying the change', async () => {
    const { store, api } = setup();
    api.update.mockRejectedValueOnce(new RequestFailure(409));
    await store.update('settings', cmd);
    expect(api.update).toHaveBeenCalledOnce();
    expect(api.list).toHaveBeenCalledOnce();
    expect(store.notice()).toContain('not applied');
  });
  it('accepts only the expected public registration shape', () => {
    const sample = { kid: 'stage', kty: 'RSA', alg: 'RS256', n: 'A'.repeat(342), e: 'AQAB' };
    expect(publicKeyMatches(JSON.stringify(sample), 'stage')).toBe(true);
    expect(publicKeyMatches(JSON.stringify(sample), 'other')).toBe(false);
    expect(publicKeyMatches(JSON.stringify({ ...sample, d: 'private' }), 'stage')).toBe(false);
    expect(publicKeyMatches('invalid', 'stage')).toBe(false);
  });
});
