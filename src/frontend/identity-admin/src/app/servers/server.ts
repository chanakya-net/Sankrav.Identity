import { digest } from '../core/command-intent';

export interface Server {
  workload: string;
  owner: string;
  origins: string[];
  receiverOrigin: string;
  certificate: string;
  version: string;
  expiresAt: string;
  product: string | null;
}
export interface Fields {
  workload: string;
  owner: string;
  publicOrigin: string;
  extraOrigins?: string[];
  receiverOrigin: string;
  certificate: string;
}
export interface Request extends Fields {
  id: string;
  state: 'pending' | 'expired' | 'declined' | 'withdrawn' | 'approved';
  requestedAt: string;
  seen: boolean;
  change?: boolean;
  priorVersion?: string | null;
  originIps?: string[];
  requestedBy: string;
  mine: boolean;
  reviewer: string | null;
  reviewing: boolean;
  check:
    | 'ready'
    | 'waiting'
    | 'certificate'
    | 'dns'
    | 'network'
    | 'invalid'
    | 'inUse'
    | 'addresses'
    | 'expiry'
    | 'conflict'
    | 'unavailable';
  checkedAt: string | null;
  publicAddresses: string[];
  approvedAddresses: string[];
}
export interface Inventory {
  environment: string;
  zone: string;
  servers: Server[];
  requests: Request[];
}
export interface Command extends Fields {
  operationId: string;
  action: 'request' | 'withdraw' | 'renew' | 'change';
  version: string;
}

export const empty: Fields = { workload: '', owner: '', publicOrigin: '', receiverOrigin: '', certificate: '' };

export function details(f: Fields): Fields {
  return {
    workload: f.workload.trim(),
    owner: f.owner.trim(),
    publicOrigin: f.publicOrigin.trim(),
    ...(f.extraOrigins ? { extraOrigins: f.extraOrigins.map((entry) => entry.trim()).filter(Boolean) } : {}),
    receiverOrigin: f.receiverOrigin.trim(),
    certificate: f.certificate.trim().replaceAll(':', '').toUpperCase(),
  };
}

export function intent(c: Command) {
  return digest([
    'servers',
    c.action,
    c.workload,
    c.owner,
    c.publicOrigin,
    c.receiverOrigin,
    c.certificate,
    c.version,
    ...(c.extraOrigins ?? []),
  ]);
}

function validOrigin(origin: string, zone: string) {
  if (!zone || !origin.startsWith('https://') || !origin.endsWith('.' + zone)) return false;
  const host = origin.slice(8);
  return host.length <= 253 && host.split('.').every((name) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(name));
}

export function invalid(f: Fields, zone: string): keyof Fields | '' {
  if (!/^[a-z0-9][a-z0-9.-]{1,89}$/.test(f.workload)) return 'workload';
  if (!/^[a-zA-Z0-9 ._-]{2,90}$/.test(f.owner)) return 'owner';
  if (!validOrigin(f.publicOrigin, zone)) return 'publicOrigin';
  const origins = [f.publicOrigin, ...(f.extraOrigins ?? [])];
  if (invalidOrigins(origins, zone)) return 'extraOrigins';
  if (!validOrigin(f.receiverOrigin, zone) || origins.includes(f.receiverOrigin)) return 'receiverOrigin';
  if (!/^[A-F0-9]{64}$/.test(f.certificate)) return 'certificate';
  return '';
}

function invalidOrigins(origins: string[], zone: string) {
  return (
    origins.length > 12 || new Set(origins).size !== origins.length || origins.some((url) => !validOrigin(url, zone))
  );
}

export function serverFields(server: Server): Fields {
  const { workload, owner, receiverOrigin, certificate, origins } = server;
  return { workload, owner, publicOrigin: origins[0], extraOrigins: origins.slice(1), receiverOrigin, certificate };
}

export function rows(inventory: Inventory | null, pending: Request[]) {
  const requests = new Set(pending.map((r) => r.workload));
  const now = Date.now();
  return inventory?.servers.map((server) => ({
    ...server,
    expired: Date.parse(server.expiresAt) <= now,
    renewing: requests.has(server.workload),
  }));
}
