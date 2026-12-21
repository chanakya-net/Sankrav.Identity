import { DatePipe } from '@angular/common';
import { ChangeDetectionStrategy, Component, computed, inject, input, output, signal } from '@angular/core';
import { TranslocoDirective, TranslocoPipe } from '@jsverse/transloco';
import { IbButtonDirective } from '@identity/ui';
import type { Account } from '../core/contracts';
import { Session } from '../core/session';
import type { CaseDetail } from './cases.store';
import { CustodyStore, type Action, type Target } from './custody.store';

export function canAuthorize(detail: CaseDetail) {
  return (
    detail.state === 'approved' &&
    !detail.authorizedUntil &&
    detail.notices.length > 0 &&
    detail.notices.every((item) => item.evidenceAt) &&
    detail.dependencies.every((item) => item.status === 'Ready')
  );
}

@Component({
  selector: 'identity-custody',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [TranslocoDirective, TranslocoPipe, DatePipe, IbButtonDirective],
  providers: [CustodyStore],
  templateUrl: './custody-panel.html',
  styleUrl: './custody-panel.css',
})
export class CustodyPanel {
  readonly store = inject(CustodyStore);
  readonly account = input<Account>();
  readonly detail = input<CaseDetail>();
  readonly refresh = output<string>();
  readonly choice = signal<Target | null>(null);
  readonly canAuthorize = canAuthorize;
  readonly uuid = '[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}';
  readonly ticket = '[A-Za-z0-9._\\-]{4,120}';
  private readonly session = inject(Session);
  readonly permitted = computed(() => {
    if (!this.session.current()?.productScopes?.includes('*') || !this.session.can('cases.read')) return false;
    const account = this.account();
    if (account)
      return (
        this.session.can('users.close') &&
        this.session.can('users.read') &&
        ['active', 'disabled', 'locked'].includes(account.state)
      );
    return this.detail()?.mayAttest && this.session.can('cases.attest');
  });
  readonly category = computed(() => (this.detail()?.kind === 'closure' ? 'retention' : 'identity'));
  readonly evidence = computed(() =>
    this.detail()?.evidence.filter((item) => item.reference && item.category === this.category()),
  );

  prepare(action: Action, destination?: string) {
    const account = this.account();
    const detail = this.detail();
    if (this.store.busy() || !this.permitted()) return;
    this.store.reset();
    if (account && action === 'closure') this.choice.set({ id: account.id, version: account.revision, action });
    else if (detail) this.choice.set({ id: detail.id, version: detail.version, action, destination });
    this.focus('h4');
  }

  async submit(event: Event, form: HTMLFormElement, password: HTMLInputElement, code: HTMLInputElement) {
    event.preventDefault();
    const target = this.choice();
    if (!target || !this.permitted()) return;
    const reference = String(new FormData(form).get('reference') ?? '');
    const pending = this.store.submit(target, reference.trim(), password.value, code.value);
    password.value = '';
    code.value = '';
    await pending;
    this.focus('[role]');
  }

  cancel() {
    this.store.reset();
    this.choice.set(null);
    this.focus('button');
  }

  private focus(selector: string) {
    requestAnimationFrame(() => document.querySelector<HTMLElement>('identity-custody ' + selector)?.focus());
  }
}
