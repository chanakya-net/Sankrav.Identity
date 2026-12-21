import { OperatorHandoff } from './operator-handoff';
import { ChangeDetectionStrategy, Component, computed, inject, signal } from '@angular/core';
import { TranslocoPipe } from '@jsverse/transloco';
import { IbButtonDirective } from '@identity/ui';
import { Session } from '../core/session';
import { OperatorsStore, type OperatorRecoveryCase } from './operators.store';

@Component({
  selector: 'identity-operator-recovery-panel',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [IbButtonDirective, TranslocoPipe, OperatorHandoff],
  styleUrl: './operator-workflow.css',
  templateUrl: './operator-recovery-panel.html',
})
export class OperatorRecoveryPanel {
  readonly store = inject(OperatorsStore);
  readonly session = inject(Session);
  readonly selected = signal('');
  readonly approval = signal<OperatorRecoveryCase | null>(null);
  readonly reason = signal('');
  readonly mode = signal<'approve' | 'cancel'>('approve');
  readonly eligible = computed(() =>
    this.store
      .operators()
      .filter((row) => row.id !== this.session.current()?.id && ['active', 'recovery_pending'].includes(row.state)),
  );
  canReview(row: OperatorRecoveryCase) {
    const id = this.session.current()?.id;
    return !row.stale && !row.approved && row.proposer !== id && row.target !== id && this.session.can('roles.approve');
  }
  request(id: string) {
    this.selected.set(id);
    this.approval.set(null);
    this.reason.set('');
  }
  review(row: OperatorRecoveryCase, mode: 'approve' | 'cancel') {
    this.mode.set(mode);
    this.approval.set(row);
    this.selected.set('');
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
    const target = this.eligible().find((row) => row.id === this.selected());
    const approval = this.approval();
    if (target) {
      const data = { operationId, target: target.id, version: target.version, incidentRef: reason };
      const intent = [target.id, target.version, reason].join('|');
      void this.store.submit('operator-recovery', data, 'operators.recover', intent, pw, otp);
    } else if (approval) {
      const data = { operationId, reason };
      const mode = this.mode();
      const intent = (mode === 'cancel' ? [approval.id, 'cancel', reason] : [approval.id, reason]).join('|');
      const grant = mode === 'cancel' ? 'operators.recover' : 'roles.approve';
      void this.store.submit('operator-recovery/' + approval.id + '/' + mode, data, grant, intent, pw, otp);
    }
    this.selected.set('');
    this.approval.set(null);
  }
}
