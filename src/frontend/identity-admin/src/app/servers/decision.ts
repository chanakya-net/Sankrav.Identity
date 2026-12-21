import { digest } from '../core/command-intent';
import type { Operator } from '../core/contracts';
import type { Request } from './server';

export type Action = 'approve' | 'reject';
export interface Choice {
  request: Request;
  action: Action;
}
export interface Decision {
  operationId: string;
  action: Action;
  evidence: string;
  publicAddresses: string[];
  approvedAddresses: string[];
  originIps?: string[];
}
export interface Outcome {
  status: 'pending' | 'approved' | 'declined' | 'failed';
  error: string | null;
}

export function reviewer(operator: Operator | null, r: Request) {
  return (
    operator?.productScopes?.includes('*') &&
    operator.grants.includes('applications.read') &&
    operator.grants.includes('applications.approve') &&
    r.state === 'pending' &&
    r.mine === false &&
    !r.reviewing
  );
}

export function ready(r: Request) {
  return r.check === 'ready' && r.seen && r.publicAddresses.length > 0 && r.approvedAddresses.length > 0;
}

export function decision({ request, action }: Choice, evidence: string): Decision {
  return {
    operationId: crypto.randomUUID(),
    action,
    evidence,
    publicAddresses: action === 'approve' ? [...request.publicAddresses] : [],
    approvedAddresses: action === 'approve' ? [...request.approvedAddresses] : [],
    originIps: action === 'approve' ? [...(request.originIps ?? [])] : [],
  };
}

export function decisionIntent(id: string, body: Decision) {
  return digest([
    'server-review',
    id,
    body.action,
    body.evidence,
    body.publicAddresses.join(','),
    body.approvedAddresses.join(','),
    ...(body.originIps ?? []),
  ]);
}
