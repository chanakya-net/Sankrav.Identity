import { describe, expect, it } from 'vitest';
import { available, navigation } from '../core/workspaces';
import { details, intent, invalid } from './server';

const zone = 'sankrav.test';
const fields = {
  workload: 'inventory-web-local',
  owner: 'Inventory Team',
  publicOrigin: 'https://app.sankrav.test',
  receiverOrigin: 'https://internal.sankrav.test',
  certificate: 'AB'.repeat(32),
};

describe('Server requests', () => {
  it('keeps global navigation and direct routes consistent', () => {
    const grants = ['applications.read', 'applications.manage'];
    expect(available(grants, 'servers', ['*'])?.key).toBe('servers');
    expect(available(grants, 'servers', ['retail'])?.key).toBe('applications');
    expect(navigation(['applications.manage'], ['*'])).toEqual([]);
  });
  it('reviews and submits the same normalized certificate pin', () => {
    const input = { ...fields, certificate: 'ab:'.repeat(31) + 'ab', owner: '  Inventory Team  ' };
    expect(details(input)).toEqual(fields);
    expect(invalid(details(input), zone)).toBe('');
    expect(invalid({ ...fields, certificate: 'private-key' }, zone)).toBe('certificate');
  });
  it('requires distinct HTTPS origins inside the exact environment domain', () => {
    expect(invalid({ ...fields, receiverOrigin: fields.publicOrigin }, zone)).toBe('receiverOrigin');
    for (const bad of ['http://app.', 'https://bad@.', 'https://bad-', 'https://-foo.', 'https://.']) {
      expect(invalid({ ...fields, publicOrigin: bad + zone }, zone)).toBe('publicOrigin');
    }
    for (const suffix of ['/', ':443', '/login', '?a=b', '#token', '.other']) {
      expect(invalid({ ...fields, publicOrigin: fields.publicOrigin + suffix }, zone)).toBe('publicOrigin');
    }
  });
  it('validates all additional origins and binds changes to the prior server', async () => {
    const extraOrigins = ['https://other.sankrav.test'];
    const command = { ...fields, extraOrigins, operationId: 'ref', action: 'change' as const, version: 'v1' };
    expect(invalid(command, zone)).toBe('');
    expect(invalid({ ...command, extraOrigins: [fields.receiverOrigin] }, zone)).toBe('receiverOrigin');
    expect(invalid({ ...command, extraOrigins: [fields.publicOrigin] }, zone)).toBe('extraOrigins');
    expect(invalid({ ...command, extraOrigins: ['http://other.sankrav.test'] }, zone)).toBe('extraOrigins');
    expect(invalid({ ...command, extraOrigins: Array(12).fill(extraOrigins[0]) }, zone)).toBe('extraOrigins');
    const expected = await intent(command);
    expect(await intent({ ...command, version: 'v2' })).not.toBe(expected);
    expect(await intent({ ...command, extraOrigins: [] })).not.toBe(expected);
    expect(await intent({ ...command, action: 'renew' })).not.toBe(expected);
  });
  it('binds a proof to a single action, directory version and exact server details', async () => {
    const command = { ...fields, operationId: 'operation', action: 'renew' as const, version: 'v1' };
    const expected = await intent(command);
    expect(await intent({ ...command, action: 'withdraw' })).not.toBe(expected);
    expect(await intent({ ...command, version: 'v2' })).not.toBe(expected);
    for (const key of Object.keys(fields)) {
      expect(await intent({ ...command, [key]: 'x' })).not.toBe(expected);
    }
  });
});
