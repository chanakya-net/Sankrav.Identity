import { ChangeDetectionStrategy, Component, computed, inject, input, signal } from '@angular/core';
import { TranslocoPipe } from '@jsverse/transloco';
import { IbButtonDirective } from '@identity/ui';
import { Session } from '../core/session';
import type { Area } from '../core/workspaces';
import { OperatorRecoveryPanel } from './operator-recovery-panel';
import { OperatorInvitePanel } from './operator-invite-panel';
import { OperatorsStore, type OperatorRow, type Proposal } from './operators.store';

@Component({
  selector: 'identity-operators',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [IbButtonDirective, TranslocoPipe, OperatorInvitePanel, OperatorRecoveryPanel],
  providers: [OperatorsStore],
  styleUrl: './operator-workflow.css',
  templateUrl: './operators.html',
})
export class Operators {
  readonly area = input.required<Area>();
  readonly store = inject(OperatorsStore);
  readonly session = inject(Session);
  readonly expanded = signal<string | null>(null);
  readonly hasActions = computed(
    () =>
      this.session.can('roles.propose') &&
      this.store.operators().some((row) => !row.protectedOperator && row.id !== this.session.current()?.id),
  );
  readonly selected = signal<OperatorRow | null>(null);
  readonly proposal = signal<Proposal | null>(null);
  readonly action = signal('grants');
  readonly grants = signal<string[]>([]);
  readonly scopes = signal('');
  readonly decision = signal('approved');
  readonly reason = signal('');
  readonly removed = computed(() => this.selected()?.grants.filter((g) => !this.grants().includes(g)) ?? []);
  readonly added = computed(() => this.grants().filter((g) => !this.selected()?.grants.includes(g)));
  constructor() {
    void this.store.load();
  }
  select(row: OperatorRow) {
    this.proposal.set(null);
    this.selected.set(row);
    this.grants.set([...row.grants]);
    this.scopes.set(row.productScopes.join(','));
    this.reason.set('');
    this.action.set('grants');
  }
  review(proposal: Proposal) {
    this.selected.set(null);
    this.proposal.set(proposal);
    this.reason.set('');
    this.decision.set(proposal.stale ? 'rejected' : 'approved');
  }
  toggle(grant: string, checked: boolean) {
    this.grants.update((grants) => (checked ? [...grants, grant] : grants.filter((g) => g !== grant)));
  }
  submit(event: Event, password: HTMLInputElement, code: HTMLInputElement) {
    event.preventDefault();
    const pw = password.value;
    const otp = code.value;
    password.value = '';
    code.value = '';
    const operationId = crypto.randomUUID();
    const reason = this.reason().trim();
    const selected = this.selected();
    const proposal = this.proposal();
    if (selected) {
      const data = {
        operationId,
        target: selected.id,
        version: selected.version,
        action: this.action(),
        grants: this.grants(),
        productScopes: this.scopes()
          .split(',')
          .map((v) => v.trim())
          .filter(Boolean),
        reason,
      };
      const intent = [
        data.target,
        data.version,
        data.action,
        data.grants.join(','),
        data.productScopes.join(','),
        reason,
      ].join('|');
      void this.store.submit('grant-proposals', data, 'roles.propose', intent, pw, otp);
    } else if (proposal) {
      const data = { operationId, proposalId: proposal.id, decision: this.decision(), reason };
      const intent = [proposal.id, data.decision, reason].join('|');
      void this.store.submit('grant-proposals/' + proposal.id + '/decisions', data, 'roles.approve', intent, pw, otp);
    }
    this.selected.set(null);
    this.proposal.set(null);
  }
}
