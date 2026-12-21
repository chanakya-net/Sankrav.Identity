import { TestBed } from '@angular/core/testing';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { MaintenanceApi, type Task } from './maintenance-api';
import { MaintenanceStore } from './maintenance.store';
import { readFields } from './maintenance-input';

const launch = 'X'.repeat(43);
const rotated = 'Y'.repeat(43);
const task: Task = {
  id: 'test',
  group: 'Test',
  description: 'Test',
  label: 'Test',
  fields: [{ name: 'key', label: 'Test', type: 'password', options: [], optional: false, help: '' }],
  confirm: true,
};
const inventory = { operations: [task], project: 'demo', session: rotated };

function setup(initial: object = inventory) {
  const fetch = vi.fn().mockResolvedValueOnce(Response.json(initial));
  vi.stubGlobal('fetch', fetch);
  const api = new MaintenanceApi(launch);
  TestBed.configureTestingModule({ providers: [MaintenanceStore, { provide: MaintenanceApi, useValue: api }] });
  const store = TestBed.inject(MaintenanceStore);
  const fields = new FormData();
  fields.set('key', 'test-value');
  return { store, fetch, api, fields };
}

afterEach(() => {
  TestBed.resetTestingModule();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe('Local maintenance', () => {
  it('exchanges a launch link only once, sends no cookies and keeps secrets out of view state', async () => {
    const { store, fetch, fields, api } = setup();
    await store.open();
    expect(store.inventory()).toEqual({ project: 'demo', operations: [task] });
    expect(fetch.mock.calls[0][1].headers.Authorization).toBe('Bearer ' + launch);
    const current = store.task() as Task;
    await store.run(current, fields, false);
    expect(fetch).toHaveBeenCalledTimes(1);
    fetch.mockResolvedValueOnce(Response.json({ message: 'ok' }));
    await Promise.all([store.run(current, fields, true), store.run(current, fields, true)]);
    expect(fetch).toHaveBeenCalledTimes(2);
    const [url, options] = fetch.mock.calls[1];
    expect(url).toBe('/maintenance');
    expect(options).toMatchObject({
      credentials: 'omit',
      method: 'POST',
      redirect: 'error',
      cache: 'no-store',
      headers: { Authorization: 'Bearer ' + rotated, 'Content-Type': 'application/json' },
    });
    expect(JSON.parse(options.body)).toEqual({
      action: 'test',
      fields: { key: 'test-value' },
      operationId: store.operation(),
      confirmed: true,
    });
    expect(store.result()).toEqual({ message: 'ok' });
    fetch.mockResolvedValueOnce(Response.json({ message: 'closed' }));
    await store.exit();
    expect(fetch.mock.calls[2][1].headers.Authorization).toBe('Bearer ' + rotated);
    expect(store.phase()).toBe('closed');
    expect(store.inventory()).toBeNull();
    await expect(api.open()).rejects.toMatchObject({ code: 'expired' });
  });
  it('rejects missing, invalid or reused launch credentials and invalid inventory', async () => {
    const { api, fetch } = setup({ ...inventory, session: launch });
    await expect(new MaintenanceApi('bad').open()).rejects.toMatchObject({ code: 'expired' });
    expect(fetch).not.toHaveBeenCalled();
    await expect(api.open()).rejects.toMatchObject({ code: 'unavailable' });
    fetch.mockResolvedValueOnce(
      Response.json({ ...inventory, operations: [{ ...task, fields: [{ type: 'unknown' }] }] }),
    );
    await expect(new MaintenanceApi(launch).open()).rejects.toMatchObject({ code: 'unavailable' });
  });
  it('clears the session and task when expired', async () => {
    vi.useFakeTimers();
    const { store, api } = setup();
    await store.open();
    vi.advanceTimersByTime(900001);
    expect(store.phase()).toBe('expired');
    expect(store.task()).toBeNull();
    await expect(api.exit()).rejects.toMatchObject({ code: 'expired' });
  });
});
describe('Maintenance failures', () => {
  it.each([
    [400, 'input'],
    [409, 'conflict'],
    [503, 'unavailable'],
  ])('handles %i without retrying', async (status, code) => {
    const { store, fetch, fields } = setup();
    await store.open();
    fetch.mockResolvedValueOnce(Response.json({ message: 'test message' }, { status: Number(status) }));
    await store.run(store.task() as Task, fields, true);
    expect(store.error()).toBe(code);
    expect(store.detail()).toBe('test message');
    expect(store.result()).toBeNull();
    expect(fetch).toHaveBeenCalledTimes(2);
  });
  it('clears stale credentials on authorization denial', async () => {
    const { store, fetch, fields } = setup();
    await store.open();
    fetch.mockResolvedValueOnce(Response.json({ message: 'denied' }, { status: 401 }));
    await store.run(store.task() as Task, fields, true);
    expect(store.phase()).toBe('expired');
    expect(store.inventory()).toBeNull();
    expect(store.operation()).toBe('');
  });
  it('blocks missing and invalid input before execution', async () => {
    const { store, fetch } = setup();
    await store.open();
    await store.run(store.task() as Task, new FormData(), true);
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(store.error()).toBe('input');
    const sample = new FormData();
    sample.set('key', new File([new Uint8Array(16385)], 'test.json'));
    const upload: Task = { ...task, fields: [{ ...task.fields[0], type: 'json' }] };
    await expect(readFields(upload, sample)).rejects.toMatchObject({ code: 'file' });
    sample.set('key', 'unlisted');
    const select: Task = { ...task, fields: [{ ...task.fields[0], type: 'select', options: ['known'] }] };
    await expect(readFields(select, sample)).rejects.toMatchObject({ code: 'input' });
  });
});
