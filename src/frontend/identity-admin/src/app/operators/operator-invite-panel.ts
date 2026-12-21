import { OperatorHandoff } from './operator-handoff';
import { ChangeDetectionStrategy, Component, inject, signal } from '@angular/core';
import { TranslocoPipe } from '@jsverse/transloco';
import { IbButtonDirective } from '@identity/ui';
import { Session } from '../core/session';
import { OperatorsStore, type Invitation } from './operators.store';

@Component({
  selector: 'identity-operator-invite-panel',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [IbButtonDirective, TranslocoPipe, OperatorHandoff],
  styleUrl: './operator-workflow.css',
  templateUrl: './operator-invite-panel.html',
})
export class OperatorInvitePanel {
  readonly store = inject(OperatorsStore);
  readonly session = inject(Session);
  readonly action = signal<'invite' | 'cancel' | 'approve' | null>(null);
  readonly selected = signal<Invitation | null>(null);
  readonly name = signal('');
  readonly reference = signal('');
  readonly reason = signal('');
  choose(action: 'invite' | 'cancel' | 'approve', row: Invitation | null = null) {
    this.action.set(action);
    this.selected.set(row);
    this.name.set('');
    this.reference.set('');
    this.reason.set('');
  }
  submit(event: Event, password: HTMLInputElement, code: HTMLInputElement) {
    event.preventDefault();
    const operationId = crypto.randomUUID();
    const reason = this.reason().trim();
    const pw = password.value;
    const otp = code.value;
    password.value = '';
    code.value = '';
    const action = this.action();
    const row = this.selected();
    if (action === 'invite') {
      const data = { operationId, name: this.name().trim(), deliveryRef: this.reference().trim(), reason };
      const intent = [data.name, data.deliveryRef, reason].join('|');
      void this.store.submit('operator-invitations', data, 'operators.invite', intent, pw, otp);
    } else if (row && action) {
      const intent = [row.id, action, reason].join('|');
      const grant = action === 'approve' ? 'roles.approve' : 'operators.invite';
      const data = { operationId, reason };
      void this.store.submit('operator-invitations/' + row.id + '/' + action, data, grant, intent, pw, otp);
    }
    this.action.set(null);
  }
}
