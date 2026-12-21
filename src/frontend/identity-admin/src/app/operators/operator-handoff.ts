import { DatePipe } from '@angular/common';
import { ChangeDetectionStrategy, Component, computed, inject, input, signal } from '@angular/core';
import { TranslocoDirective, TranslocoPipe } from '@jsverse/transloco';
import { IbButtonDirective } from '@identity/ui';
import { Session } from '../core/session';
import { HandoffStore } from './handoff.store';
import type { Invitation, OperatorRecoveryCase } from './operators.store';

@Component({
  selector: 'identity-operator-handoff',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [DatePipe, TranslocoDirective, TranslocoPipe, IbButtonDirective],
  providers: [HandoffStore],
  templateUrl: './operator-handoff.html',
  styleUrl: './operator-workflow.css',
  host: { '(window:pagehide)': 'close()' },
})
export class OperatorHandoff {
  readonly row = input.required<Invitation | OperatorRecoveryCase>();
  readonly store = inject(HandoffStore);
  readonly session = inject(Session);
  readonly show = signal(false);
  readonly recovery = computed(() => {
    const row = this.row();
    return 'notified' in row ? row : null;
  });
  readonly notice = computed(() => !!this.recovery() && !this.recovery()?.notified);
  readonly action = computed(() => {
    const row = this.row();
    const actor = this.session.current()?.id;
    const issuer = row.proposer === actor;
    const grant = this.recovery() ? 'operators.recover' : 'operators.invite';
    const role = issuer ? grant : 'roles.approve';
    if (!actor || (!issuer && (row.reviewer !== actor || this.notice())) || !this.session.can(role)) return null;
    const kind = this.notice() ? 'notice' : this.recovery() ? 'recover' : 'invite';
    return { kind, grant: role, id: row.id } as const;
  });
  close() {
    this.show.set(false);
    this.store.clear();
  }
  submit(event: Event, reference: string, password: HTMLInputElement, code: HTMLInputElement) {
    event.preventDefault();
    const action = this.action();
    if (action) void this.store.issue(action, reference, password.value, code.value);
    password.value = '';
    code.value = '';
  }
}
