import type { Change, Transition, Workspace } from './contracts';

export async function digest(fields: (string | number | undefined)[]) {
  const framed = fields
    .map((field) => (field === undefined ? '-:' : String(field).length + ':' + String(field)))
    .join('');
  const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(framed));
  return [...new Uint8Array(bytes)]
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();
}

export function accountIntent(command: Transition) {
  return digest(['users', command.id, command.revision, command.action, command.reason, command.contactId]);
}

export function workspaceIntent(area: Workspace, command: Change) {
  if (area === 'applications' && command.action === 'invitation-limit') {
    return digest([area, command.id, command.action, command.reason, command.version, command.invitationDays]);
  }
  return digest([
    area,
    command.id,
    command.action,
    command.reason,
    command.version,
    command.from,
    command.to,
    command.replacement,
    command.publicJwk,
  ]);
}
