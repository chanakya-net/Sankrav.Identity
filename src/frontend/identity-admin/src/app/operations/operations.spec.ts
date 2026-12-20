import { TestBed } from '@angular/core/testing';
import { describe, expect, it, vi } from 'vitest';
import { AdminApi } from '../core/contracts';
import { AuditStore, validFilter } from './audit.store';
import { DeliveryStore, validReplay } from './delivery.store';
import { ReplayReviewStore } from './replay-review.store';

function setup() {
  const api = { request: vi.fn() };
  TestBed.configureTestingModule({
    providers: [DeliveryStore, AuditStore, ReplayReviewStore, { provide: AdminApi, useValue: api }],
  });
  return {
    api,
    delivery: TestBed.inject(DeliveryStore),
    audit: TestBed.inject(AuditStore),
    review: TestBed.inject(ReplayReviewStore),
  };
}
const filter = { from: '2026-12-01T00:00:00Z', until: '2026-12-20T00:00:00Z' };
describe('Delivery', () => {
  it('requires a bounded range of safe integer positions', () => {
    expect(validReplay(1, 500)).toBe(true);
    expect(validReplay(1, 501)).toBe(false);
    expect(validReplay(0, 1)).toBe(false);
    expect(validReplay(2, 1)).toBe(false);
    expect(validReplay(1.5, 2)).toBe(false);
  });
  it('keeps transport receipt and product application evidence separate', async () => {
    const { api, delivery } = setup();
    const item = {
      id: 'event-1',
      position: 9,
      type: 'AccountClosed',
      occurred: '2026-12-20T00:00:00Z',
      state: 'delivered',
      attempts: 2,
      received: '2026-12-20T00:01:00Z',
      applied: null,
      completed: '2026-12-20T00:01:00Z',
      leaseUntil: null,
    };
    api.request.mockResolvedValueOnce({ items: [item], next: 9 });
    await delivery.history('retail');
    expect(delivery.page.items()[0].received).not.toBeNull();
    expect(delivery.page.items()[0].applied).toBeNull();
    api.request.mockResolvedValueOnce({ items: [] });
    await delivery.history('retail', 9);
    expect(api.request).toHaveBeenLastCalledWith('events/history', { product: 'retail', before: 9 });
  });
  it('binds replay preview to product and range and clears it when changing product', async () => {
    const { api, delivery } = setup();
    api.request.mockResolvedValueOnce({ items: [] });
    await delivery.history('retail');
    api.request.mockResolvedValueOnce({ eligible: 2, complete: true });
    await delivery.review(5, 6);
    expect(delivery.preview()).toEqual({ product: 'retail', from: 5, to: 6, eligible: 2, complete: true });
    api.request.mockResolvedValueOnce({ items: [] });
    await delivery.history('garage');
    expect(delivery.preview()).toBeNull();
  });
  it('requires a matching complete replay preview before confirmation and invalidates stale results', async () => {
    const { api, review } = setup();
    const command = {
      id: 'product_events:retail',
      version: '1',
      operationId: 'case',
      action: 'replay',
      reason: 'Incident review',
      from: 3,
      to: 5,
    };
    expect(review.matches(command)).toBe(false);
    api.request.mockResolvedValueOnce({ complete: true, eligible: 3 });
    await review.review(command);
    expect(review.matches(command)).toBe(true);
    expect(review.matches({ ...command, to: 6 })).toBe(false);
    review.clear();
    expect(review.matches(command)).toBe(false);
  });
});

describe('Audit', () => {
  it('validates audit date bounds and opaque references before requesting records', () => {
    expect(validFilter(filter)).toBe(true);
    expect(validFilter({ ...filter, until: filter.from })).toBe(false);
    expect(validFilter({ ...filter, until: '2027-01-10T00:00:00Z' })).toBe(false);
    expect(validFilter({ ...filter, correlation: 'not-a-uuid' })).toBe(false);
  });
  it('exports only the searched filter with an allowed reason and clears the link on edits', async () => {
    const { api, audit } = setup();
    await audit.export('incident');
    expect(api.request).not.toHaveBeenCalled();
    api.request.mockResolvedValueOnce({ items: [], next: null });
    await audit.search(filter);
    const id = '00000000-0000-0000-0000-000000000001';
    api.request.mockResolvedValueOnce({ id });
    await audit.export('compliance');
    expect(api.request).toHaveBeenLastCalledWith('audit/exports', { filter, reason: 'compliance' });
    expect(audit.exportId()).toBe(id);
    audit.clear();
    expect(audit.exportId()).toBeNull();
  });
});
