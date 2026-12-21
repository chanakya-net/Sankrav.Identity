export interface Operator {
  name: string;
  id?: string;
  version?: string;
  sessionId?: string;
  productScopes?: string[];
  environment: string;
  grants: string[];
  csrf: string;
  accountOrigin?: string;
}

export type AccountState = 'active' | 'disabled' | 'pending' | 'closed' | 'locked';
export interface Account {
  id: string;
  name: string;
  contact: string;
  contacts: { id: string; kind: string; masked: string; verified: boolean }[];
  state: AccountState;
  products: string[];
  sessions: number;
  revision: number;
}
export interface DirectoryPage {
  items: Account[];
  counts?: Partial<Record<AccountState | 'all', number>>;
  next?: string;
}

export interface Transition {
  id: string;
  revision: number;
  operationId: string;
  action: 'disable' | 'enable' | 'close' | 'withdraw-contact-verification';
  contactId?: string;
  reason: string;
}
export interface Receipt {
  operationId: string;
  account: Account;
  delivery: 'pending' | 'acknowledged' | 'none';
}

export type Workspace =
  | 'users'
  | 'applications'
  | 'servers'
  | 'audit'
  | 'settings'
  | 'events'
  | 'keys'
  | 'operators'
  | 'roles'
  | 'cases';
export interface Row {
  id: string;
  title: string;
  value: string;
  status: string;
  detail: string;
  version?: string;
  actions?: string[];
  invitationDays?: number;
  invitationHistory?: string[];
  rollout?: { proposer: string; enable: boolean; reason: string; evidence: string; created: string };
}
export interface Change {
  id: string;
  version: string;
  operationId: string;
  action: string;
  reason: string;
  from?: number;
  to?: number;
  invitationDays?: number;
  replacement?: string;
  publicJwk?: string;
}
export interface Listing {
  items: Row[];
  next?: string;
}
export class RequestFailure extends Error {
  constructor(
    readonly status: number,
    readonly detail?: unknown,
  ) {
    super('Request failed');
  }
}
export abstract class AdminApi {
  abstract request<T>(path: string, data?: object, method?: 'PATCH' | 'PUT'): Promise<T>;
  abstract stepUp(
    password: string,
    code: string,
    grant: string,
    operationId: string,
    intent: string,
  ): Promise<Operator>;
  abstract session(): Promise<Operator>;
  abstract login(name: string, password: string, code: string): Promise<Operator>;
  abstract logout(): Promise<void>;
  abstract search(query: string, state: string, cursor?: string): Promise<DirectoryPage>;
  abstract transition(command: Transition): Promise<Receipt>;
  abstract receipt(operationId: string): Promise<Receipt>;
  abstract update(area: Workspace, change: Change): Promise<{ operationId: string }>;
  abstract list(area: Workspace, cursor?: string): Promise<Listing>;
}
