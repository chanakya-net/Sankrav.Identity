import { DatePipe } from '@angular/common';
import { ChangeDetectionStrategy, Component, computed, inject, signal } from '@angular/core';
import { TranslocoDirective, TranslocoPipe } from '@jsverse/transloco';
import { IbButtonDirective } from '@identity/ui';
import { Session } from '../core/session';
import { DecisionForm } from './decision-form';
import { ready, reviewer, type Choice } from './decision';
import { ServersStore } from './servers.store';
import {
  details,
  empty,
  invalid,
  rows,
  serverFields,
  type Command,
  type Fields,
  type Request,
  type Server,
} from './server';

@Component({
  selector: 'identity-servers',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [DecisionForm, DatePipe, IbButtonDirective, TranslocoDirective, TranslocoPipe],
  providers: [ServersStore],
  templateUrl: './servers.html',
  styleUrl: './servers.css',
})
export class Servers {
  readonly store = inject(ServersStore);
  readonly decision = signal<Choice | null>(null);
  readonly ready = ready;
  readonly reviewer = reviewer;
  readonly session = inject(Session);
  readonly draft = history.state?.draft && history.state?.operator === this.session.current()?.id;
  readonly fields = signal<Fields>(empty);
  readonly editing = signal(false);
  readonly review = signal<Command | null>(null);
  readonly error = signal('');
  readonly notice = signal('');
  readonly pending = computed(() => this.store.inventory()?.requests.filter((r) => r.state === 'pending') ?? []);
  readonly history = computed(() => this.store.inventory()?.requests.filter((r) => r.state !== 'pending') ?? []);
  readonly servers = computed(() => rows(this.store.inventory(), this.pending()));
  readonly changing = signal<Server | null>(null);
  constructor() {
    this.refresh();
  }
  refresh(result = '') {
    if (this.decision()) {
      this.decision.set(null);
      this.focus();
    }
    this.notice.set(result === 'approved' ? 'approvedNotice' : result);
    void this.store.load();
  }
  readonly backToDraft = history.back.bind(history);
  private focus(selector = 'identity-servers h2[tabindex]') {
    requestAnimationFrame(() => document.querySelector<HTMLElement>(selector)?.focus());
  }
  edit(fields: Fields = empty, server: Server | null = null) {
    this.changing.set(server);
    this.store.clear();
    this.error.set('');
    this.notice.set('');
    this.review.set(null);
    this.editing.set(true);
    this.fields.set(fields);
    this.focus();
  }
  close() {
    this.store.clear();
    this.error.set('');
    this.editing.set(false);
    this.review.set(null);
    this.focus();
  }
  prepare(event: Event, fields: Fields) {
    event.preventDefault();
    const data = details(fields);
    const error = invalid(data, this.store.inventory()?.zone ?? '');
    this.error.set(error);
    if (error) {
      this.focus('#server-' + error);
      return;
    }
    this.fields.set(data);
    const server = this.changing();
    this.begin(data, server ? 'change' : 'request', server?.version ?? '');
  }
  existing(server: Server, action: 'renew' | 'change') {
    const fields = serverFields(server);
    if (action === 'change') this.edit(fields, server);
    else this.begin(fields, action, server.version);
  }
  withdraw(request: Request) {
    const { workload, owner, publicOrigin, extraOrigins, receiverOrigin, certificate } = request;
    this.begin({ workload, owner, publicOrigin, extraOrigins, receiverOrigin, certificate }, 'withdraw', request.id);
  }
  private begin(fields: Fields, action: Command['action'], version: string) {
    this.store.clear();
    this.notice.set('');
    this.review.set({ ...fields, action, version, operationId: crypto.randomUUID() });
    this.focus();
  }
  async submit(event: Event, command: Command, password: HTMLInputElement, code: HTMLInputElement) {
    event.preventDefault();
    const done = this.store.submit(command, password.value, code.value);
    password.value = '';
    code.value = '';
    if (await done) this.completed(command);
    else this.focus('identity-servers [role="alert"]');
  }
  async retry(command: Command) {
    if (await this.store.retryLast()) this.completed(command);
    else this.focus('identity-servers [role="alert"]');
  }
  private completed(command: Command) {
    this.notice.set(command.action === 'withdraw' ? 'removed' : 'sent');
    this.editing.set(false);
    this.review.set(null);
    this.focus();
  }
}
