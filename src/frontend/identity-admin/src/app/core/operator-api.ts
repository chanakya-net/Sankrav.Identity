import { Injectable } from '@angular/core';
import type { Change, DirectoryPage, Listing, Operator, Receipt, Transition, Workspace } from './contracts';
import { AdminApi, RequestFailure } from './contracts';

@Injectable()
export class OperatorApi extends AdminApi {
  private csrf = '';
  private generation = 0;

  private async send<T>(path: string, data?: object, method?: 'PATCH' | 'PUT'): Promise<T> {
    const headers = new Headers({ Accept: 'application/json' });
    if (data) {
      headers.set('Content-Type', 'application/json');
      headers.set('X-CSRF', this.csrf);
    }
    const response = await fetch('/admin/v1/' + path, {
      method: method ?? (data ? 'POST' : 'GET'),
      body: data ? JSON.stringify(data) : undefined,
      cache: 'no-store',
      credentials: 'same-origin',
      redirect: 'error',
      signal: AbortSignal.timeout(12000),
      headers,
    });
    if (!response.ok) {
      const detail = response.headers.get('content-type')?.includes('application/json')
        ? await response.json().catch(() => undefined)
        : undefined;
      throw new RequestFailure(response.status, detail);
    }
    if (response.status === 204) return undefined as T;
    if (!response.headers.get('content-type')?.includes('application/json')) throw new RequestFailure(502);
    return response.json() as Promise<T>;
  }

  private accept(operator: Operator, generation: number) {
    if (generation !== this.generation || !operator?.csrf || !operator.name || !Array.isArray(operator.grants))
      throw new RequestFailure(401);
    this.csrf = operator.csrf;
    return operator;
  }

  async session() {
    const generation = this.generation;
    return this.accept(await this.send<Operator>('session'), generation);
  }

  async login(name: string, password: string, code: string) {
    const generation = ++this.generation;
    const start = await this.send<{ csrf: string }>('session/start');
    if (!start.csrf || generation !== this.generation) throw new RequestFailure(403);
    this.csrf = start.csrf;
    return this.accept(await this.send<Operator>('session/login', { name, password, code }), generation);
  }

  override request<T>(path: string, data?: object, method?: 'PATCH' | 'PUT') {
    return this.send<T>(path, data, method);
  }

  override async stepUp(password: string, code: string, grant: string, operationId: string, intent: string) {
    const generation = ++this.generation;
    return this.accept(
      await this.send<Operator>('session/step-up', { password, code, grant, operationId, intent }),
      generation,
    );
  }

  async logout() {
    ++this.generation;
    await this.send<void>('session/logout', {});
    this.csrf = '';
  }

  search(query: string, state: string, cursor?: string) {
    return this.send<DirectoryPage>('users/search', { query, state, cursor });
  }

  transition(command: Transition) {
    return this.send<Receipt>('users/' + encodeURIComponent(command.id) + '/' + command.action, command);
  }

  receipt(operationId: string) {
    return this.send<Receipt>('receipts/' + encodeURIComponent(operationId));
  }

  update(area: Workspace, change: Change) {
    if (area === 'applications' && change.action === 'invitation-limit') {
      const { id, version, operationId, reason, invitationDays } = change;
      return this.send<{ operationId: string }>('applications/invitation-limit', {
        id,
        version,
        operationId,
        reason,
        invitationDays,
      });
    }
    return this.send<{ operationId: string }>(area, change);
  }
  list(area: Workspace, cursor?: string) {
    return this.send<Listing>(area + (cursor ? '?cursor=' + encodeURIComponent(cursor) : ''));
  }
}
