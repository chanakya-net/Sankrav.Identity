import { describe, expect, it } from 'vitest';
import type { Row } from './contracts';
import { displayRow, productName } from './labels';

function sample(title: string, detail = ''): Row {
  return { id: 'reference', title, value: 'operator', status: '2026-12-19 23:05:18Z', detail };
}
describe('Console language', () => {
  it('uses a readable label for every recorded action', () => {
    const actions = [
      'login',
      'logout',
      'users.search',
      'disable',
      'enable',
      'close',
      'withdraw-contact-verification',
      'applications.enable',
      'applications.disable',
      'settings.enable',
      'settings.disable',
      'keys.register-next',
      'keys.promote',
      'keys.retire',
      'keys.deny',
      'events.pause',
      'events.resume',
      'events.replay',
    ];
    for (const action of actions) {
      const row = displayRow('audit', sample(action));
      expect(row.title).not.toBe(action);
      expect(row.title).not.toMatch(/[._](search|enable|disable|register|replay|retire|verification)/);
      expect(row.status).toContain('Dec');
    }
  });
  it('distinguishes a rejected login from a successful one', () => {
    expect(displayRow('audit', sample('login', 'Rejected')).title).toBe('Operator sign-in failed');
    expect(displayRow('audit', sample('login', 'Authenticated with MFA')).title).toBe('Operator signed in');
  });
  it('formats the filter and count without changing operator-provided details', () => {
    expect(displayRow('audit', sample('users.search', 'Filter all, returned 1')).detail).toBe(
      'All accounts · 1 result',
    );
    expect(displayRow('audit', sample('users.search', 'Filter disabled, returned 2')).detail).toBe(
      'Disabled accounts · 2 results',
    );
    expect(displayRow('audit', sample('new_event.action', 'A.B.')).detail).toBe('A.B.');
  });
  it('keeps the original ID for switch writes and translates seeded system metadata', () => {
    const row = displayRow('settings', {
      ...sample('mfa enrollment available'),
      id: 'mfa_enrollment_available',
      value: 'system:seed',
    });
    expect(row.title).toBe('Allow authenticator setup');
    expect(row.id).toBe('mfa_enrollment_available');
    expect(row.value).toBe('Initial setup');
  });
  it('keeps exact technical values when required to verify a target', () => {
    const item = displayRow('events', { ...sample('retail-web-local'), id: 'client_logout:retail-web-local' });
    expect(item.title).toBe('Retail Web Local');
    expect(item.detail).toContain('retail-web-local');
    expect(productName('retail')).toBe('Sankrav Retail');
    expect(displayRow('keys', sample('kid-live-1')).title).toBe('kid-live-1');
  });
});
