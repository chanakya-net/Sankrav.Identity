import {
  LucideUsers,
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
export function available(grants: readonly string[], key: string): Area | undefined {
  const visible = areas.filter((x) => grants.includes(x.key + '.read'));
  return visible.find((x) => x.key === key) ?? visible[0];
}
export function destination(area: Workspace) {
  return '#/' + area;
}
