import { describe, expect, it } from 'vitest';
import { accountIntent, workspaceIntent } from './command-intent';
import type { Change, Transition } from './contracts';

describe('Exact reviewed operator command intent', () => {
  it('matches the UTF-16-framed account command contract including Unicode', async () => {
    const command: Transition = {
      operationId: 'aaaaaaaa-0000-0000-0000-000000000001',
      id: '20000000-0000-0000-0000-000000000001',
      revision: 1,
      action: 'disable',
      reason: 'Reviewed Ω',
    };
    expect(await accountIntent(command)).toBe('448A4FA18B4D35AC07E64E5962D4BA816A26F11E03A8A4A3AEEE6FA6EFC93FD0');
    expect(await accountIntent({ ...command, reason: 'Reviewed' })).not.toBe(await accountIntent(command));
  });

  it('binds an invitation limit to the exact client and number of days', async () => {
    const command: Change = {
      operationId: 'aaaaaaaa-0000-0000-0000-000000000001',
      id: 'retail-web-local',
      action: 'invitation-limit',
      reason: 'Longer window',
      version: '15',
      invitationDays: 14,
    };
    const original = await workspaceIntent('applications', command);
    expect(await workspaceIntent('applications', { ...command, invitationDays: 3 })).not.toBe(original);
    expect(await workspaceIntent('applications', { ...command, id: 'garage-web-local' })).not.toBe(original);
  });

  it('binds every workspace field and distinguishes absent from empty', async () => {
    const command: Change = {
      operationId: 'aaaaaaaa-0000-0000-0000-000000000001',
      id: 'oidc:next',
      action: 'register-next',
      reason: 'Rotation',
      version: 'new',
      replacement: '',
    };
    expect(await workspaceIntent('keys', command)).toBe(
      '79273B4D3BF5E898F728590C0F1F757528CF2A3FEF4DC37F4882272E5F5615D2',
    );
    expect(await workspaceIntent('keys', { ...command, replacement: undefined })).not.toBe(
      await workspaceIntent('keys', command),
    );
  });
});
