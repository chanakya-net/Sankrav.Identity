export interface Fields {
  product: string;
  clientId: string;
  displayName: string;
  workload: string;
  publicOrigin: string;
  callbackPath: string;
  logoutPath: string;
  extraCallbacks: string[];
  extraLogouts: string[];
  receiver: string;
  eventPath: string;
  backchannelPath: string;
  profile: boolean;
  email: boolean;
  sharedDevice: boolean;
  invitations: boolean;
  invitationDays: number;
  boundEnrollment: boolean;
  signInAfterSetup: boolean;
  eventConfirmation: boolean;
}
export interface Target {
  workload: string;
  owner: string;
  origins: string[];
  receiver: string;
  version: string;
  evidence: string;
  expires: string;
}
export interface Product {
  product: string;
  clients: string[];
  eventEndpoint: string;
  backchannels: string[];
  workload: string;
}
export function stateTone(state: string) {
  if (state === 'live') return 'good';
  if (['held', 'failed', 'expired'].includes(state)) return 'bad';
  return state === 'editing' ? '' : 'waiting';
}
export interface Item {
  id: string;
  closed: boolean;
  product: string;
  clientId: string;
  displayName: string;
  mine: boolean;
  state: string;
  updatedAt: string;
  revision: number;
  step: number;
}
export interface Index {
  items: Item[];
  products: Product[];
  directory: Target[];
  global: boolean;
  issuer: string;
  environment: string;
}
interface Decision {
  id: string;
  digest: string;
  reason: string;
  approvalReason: string | null;
  approvedAt: string | null;
  approvalExpires: string | null;
  submittedAt: string;
  releaseAt: string | null;
  evidenceExpires: string | null;
  failure: string | null;
  proposer: string;
  approver: string | null;
  issuer: string;
  owner: string;
  state: string;
  destinationVersion: string;
  evidence: string | null;
  fresh: boolean;
  acknowledgedAt?: string | null;
}
/** Progress of the latest built-in test. Identity runs it with a temporary account. */
export interface TestProgress {
  open: boolean;
  opened: boolean;
  signedIn: boolean;
  reported: boolean;
  linked: boolean;
  closed: boolean;
  delivered: boolean;
  passed: boolean | null;
  failure: string | null;
  createdAt: string;
  expiresAt: string;
}
interface Operation {
  id: string;
  status: string;
  action: string;
  requestedAt: string;
  failure: string | null;
  reason: string;
  checks: { name: string; passed: boolean; detail: string }[];
}
export interface Setup {
  id: string;
  version: number;
  step: number;
  updatedAt: string;
  feedback: string | null;
  baseRevision: number;
  mine: boolean;
  closed: boolean;
  newProduct: boolean;
  fields: Fields;
  prior: Fields | null;
  current: { revision: number; disabled: boolean; held: boolean } | null;
  review: { decision: Decision; operations: Operation[]; test?: TestProgress | null } | null;
}
export const grants = {
  approve: 'applications.approve',
  return: 'applications.approve',
  cancel: 'applications.manage',
  publish: 'applications.publish',
  activate: 'applications.publish',
  recover: 'applications.emergency',
};
export type Action = keyof typeof grants;
export interface Proof {
  password: string;
  code: string;
}
export function actionOptions(setup: Setup): Action[] {
  if (!setup.review || setup.closed) return [];
  if (setup.mine) return ['cancel'];
  const { decision, operations } = setup.review;
  if (!decision.fresh || ['running', 'queued'].includes(operations[0]?.status)) return ['return'];
  switch (decision.state) {
    case 'submitted':
      return ['approve', 'return'];
    case 'approved':
    case 'verified':
      return ['publish', 'return'];
    case 'published':
      if (setup.current?.held) return decision.releaseAt ? ['activate', 'recover', 'return'] : ['recover', 'return'];
      return ['activate', 'return'];
    default:
      return ['return'];
  }
}

export function canTestSignIn(setup: Setup) {
  const review = setup.review;
  return (
    !!review &&
    ['applying', 'held'].includes(review.decision.state) &&
    !review.test?.passed &&
    setup.current?.revision === setup.baseRevision + 1 &&
    !setup.current.disabled &&
    !setup.current.held
  );
}
export const testSteps = ['opened', 'signedIn', 'reported', 'linked', 'closed', 'delivered'] as const;

export function editableRevision(setup: Setup) {
  const state = setup.review?.decision.state;
  return setup.closed && (state === 'live' || state === 'held') && setup.current;
}
export function receiverImpact(policy: Product, fields: Fields) {
  if (policy.eventEndpoint === fields.receiver + fields.eventPath) return [];
  return policy.clients.flatMap((name, i) => {
    if (name === fields.clientId) return [];
    const current = policy.backchannels[i];
    const next = current ? fields.receiver + new URL(current).pathname : '';
    return [{ name, current, next }];
  });
}

export function stepFor(setup: Setup) {
  if (!setup.review) return setup.step;
  const state = setup.review.decision.state;
  if (['submitted', 'expired'].includes(state)) return 6;
  return ['published', 'applying', 'live', 'held'].includes(state) ? 8 : 7;
}
// Incomplete drafts can omit names, but every nonempty identifier must be safe to save.
export function nameProblem(fields: Fields, required = false) {
  const { displayName, product, clientId } = fields;
  if (/[@\p{Cc}]/u.test(displayName) || (required && (!displayName?.trim() || displayName !== displayName.trim()))) {
    return 'displayName';
  }
  if ((product || required) && !/^[a-z0-9-]{1,64}$/.test(product)) return 'product';
  if (required && ['admin', 'licensing', 'licensing-admin'].includes(product)) return 'reservedProduct';
  if ((clientId || required) && !/^[a-z0-9-]{1,90}$/.test(clientId)) return 'clientId';
  return '';
}
export function issue(fields: Fields, step: number, target?: Target) {
  if (step === 1) {
    return nameProblem(fields, true) || (target ? '' : 'workload');
  }
  if (step === 2) {
    if (!target?.origins.includes(fields.publicOrigin)) return 'publicOrigin';
    if (!path(fields.callbackPath)) return 'callbackPath';
    if (!path(fields.logoutPath) || fields.callbackPath === fields.logoutPath) return 'logoutPath';
  }
  if (step === 3) return receiverIssue(fields, target);
  if (step === 4 && !validDays(fields.invitationDays)) return 'invitationDays';
  return '';
}
function path(value: string) {
  return /^\/[a-zA-Z0-9_./-]{1,255}$/.test(value) && !/^\/\//.test(value) && !/(^|\/)\.{1,2}(\/|$)/.test(value);
}
function receiverIssue(fields: Fields, target?: Target) {
  if (!target || fields.receiver !== target.receiver) return 'receiver';
  if (!path(fields.eventPath)) return 'eventPath';
  if (!path(fields.backchannelPath) || fields.eventPath === fields.backchannelPath) return 'backchannelPath';
  return '';
}
export function validDays(days: number) {
  return Number.isInteger(days) && days >= 1 && days <= 30;
}
