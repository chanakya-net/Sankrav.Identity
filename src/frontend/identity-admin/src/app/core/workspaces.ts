import {
  LucideUsers,
  LucideServerCog,
  LucideAppWindow,
  LucideScrollText,
  LucideSettings,
  LucideServer,
  LucideKeyRound,
} from '@lucide/angular';
import type { Workspace } from './contracts';
export const areas = [
  { key: 'users', label: 'Users', title: 'User access', icon: LucideUsers.icon, headers: [] },
  { key: 'operators', label: 'Operators', title: 'Operators', icon: LucideUsers.icon, headers: [] },
  { key: 'roles', label: 'Roles', title: 'Roles and permissions', icon: LucideKeyRound.icon, headers: [] },
  { key: 'cases', label: 'Cases', title: 'Support cases', icon: LucideScrollText.icon, headers: [] },
  {
    key: 'applications',
    label: 'Applications',
    title: 'Applications',
    icon: LucideAppWindow.icon,
    headers: ['Client', 'Product / platform', 'Registration'],
  },
  { key: 'servers', label: 'Servers', title: 'Servers', icon: LucideServerCog.icon, headers: [] },
  {
    key: 'audit',
    label: 'Audit',
    title: 'Audit',
    icon: LucideScrollText.icon,
    headers: ['Activity', 'Operator', 'Time (UTC)'],
  },
  {
    key: 'settings',
    label: 'Settings',
    title: 'Settings',
    icon: LucideSettings.icon,
    headers: ['Control', 'Changed by', 'Stored value'],
  },
  {
    key: 'keys',
    label: 'Signing keys',
    title: 'Signing keys',
    icon: LucideKeyRound.icon,
    headers: ['Key ID', 'Registry', 'State'],
  },
  {
    key: 'events',
    label: 'Delivery',
    title: 'Event delivery',
    icon: LucideServer.icon,
    headers: ['Target', 'Channel', 'State'],
  },
] as const;
export type Area = (typeof areas)[number];
export function navigation(grants: readonly string[], scopes?: readonly string[]) {
  return areas.filter((x) =>
    x.key === 'servers'
      ? scopes?.includes('*') && grants.includes('applications.read')
      : grants.includes(x.key + '.read'),
  );
}
export function available(grants: readonly string[], key: string, scopes?: readonly string[]): Area | undefined {
  const visible = navigation(grants, scopes);
  return visible.find((x) => x.key === key) ?? visible[0];
}
export function destination(area: Workspace) {
  return '#/' + area;
}
