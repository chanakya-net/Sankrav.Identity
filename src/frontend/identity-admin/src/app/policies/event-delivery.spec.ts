import { TestBed } from '@angular/core/testing';
import { describe, it, expect, vi } from 'vitest';
import { AdminApi, RequestFailure } from '../core/contracts';
import { Session } from '../core/session';
import { DeliverySettingStore } from './event-delivery.store';
import { EventDelivery, validMinutes } from './event-delivery';

function setup() {
  const api = { request: vi.fn() };
  const session = { stepUp: vi.fn().mockResolvedValue({}), expire: vi.fn() };
  TestBed.configureTestingModule({
    providers: [DeliverySettingStore, { provide: AdminApi, useValue: api }, { provide: Session, useValue: session }],
  });
  const change = { operationId: 'id', expectedVersion: 1, idleFallbackMinutes: 22, reason: 'Test changes' };
  return { api, session, store: TestBed.inject(DeliverySettingStore), change };
}

describe('Delivery scheduling', () => {
  it('requires positive custom minutes in the storage range', () => {
    for (const value of ['1', '10', '15', '22', '1234', '2147483647']) expect(validMinutes(value)).toBe(true);
    for (const value of ['', ' ', '0', '-1', 'abc', '1.5', '1e2', '2147483648'])
      expect(validMinutes(value)).toBe(false);
  });

  it('keeps the reviewed interval and reason after incorrect MFA while clearing both credentials', async () => {
    const { api, session, store } = setup();
    api.request.mockResolvedValue({ version: 1, idleFallbackMinutes: 10 });
    session.stepUp.mockRejectedValueOnce(new RequestFailure(403));
    const view = TestBed.runInInjectionContext(() => new EventDelivery());
    await store.refresh();
    view.edit('22');
    view.reason.set('Reduce idle checks');
    view.prepare();
    const change = view.review();
    if (!change) throw new Error('Expected a review');
    const form = document.createElement('form');
    form.innerHTML = '<input name="password" type="password" /><input name="code" />';
    for (const input of form.querySelectorAll('input')) input.value = 'synthetic';
    const event = new SubmitEvent('submit');
    Object.defineProperty(event, 'target', { value: form });
    await view.confirm(event, change);
    expect(store.notice()).toBe('proof');
    expect(view.value()).toBe('22');
    expect(view.reason()).toBe('Reduce idle checks');
    expect(view.review()).toBe(change);
    expect(store.pending()).toBeNull();
    for (const input of form.querySelectorAll('input')) expect(input.value).toBe('');
  });

  it('retains only the intended change on a lost reply and accepts a matching replay receipt', async () => {
    const { api, store, session, change } = setup();
    api.request.mockRejectedValueOnce(new Error()).mockResolvedValueOnce({ version: 2 });
    await store.save(change, { password: 'synthetic', code: '000000' });
    expect(session.stepUp).toHaveBeenCalledWith('synthetic', '000000', 'settings.manage', 'id', expect.any(String));
    expect(store.pending()).toEqual(change);
    api.request.mockResolvedValueOnce({ operationId: 'id' }).mockResolvedValueOnce({ version: 2 });
    await store.save(change);
    expect(api.request).toHaveBeenNthCalledWith(3, 'settings/event-delivery', change, 'PUT');
    expect(session.stepUp).toHaveBeenCalledOnce();
    expect(store.pending()).toBeNull();
    expect(store.notice()).toBe('saved');
  });

  it('reloads after a version conflict and does not silently resubmit', async () => {
    const { api, store, change } = setup();
    api.request.mockRejectedValueOnce(new RequestFailure(409)).mockResolvedValueOnce({ version: 2 });
    await store.save(change, { password: 'synthetic', code: '000000' });
    expect(store.notice()).toBe('stale');
    expect(store.pending()).toBeNull();
    expect(store.current()?.version).toBe(2);
  });
});
