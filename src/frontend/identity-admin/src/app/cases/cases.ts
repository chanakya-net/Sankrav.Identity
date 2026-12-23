import { CustodyPanel } from './custody-panel';
import { DatePipe } from '@angular/common';
import { ChangeDetectionStrategy, Component, inject, signal } from '@angular/core';
import { TranslocoPipe } from '@jsverse/transloco';
import { IbButtonDirective } from '@identity/ui';
import { LucideChevronRight } from '@lucide/angular';
import { Session } from '../core/session';
import { CasesStore } from './cases.store';

@Component({
  selector: 'identity-cases',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [CustodyPanel, DatePipe, TranslocoPipe, IbButtonDirective, LucideChevronRight],
  providers: [CasesStore],
  templateUrl: './cases.html',
})
export class Cases {
  readonly store = inject(CasesStore);
  readonly session = inject(Session);
  readonly action = signal('');
  readonly recommendation = signal('reject');
  readonly target = signal('');
  constructor() {
    void this.store.load();
  }
  open(id: string) {
    this.prepare('');
    void this.store.open(id);
  }
  prepare(action: string) {
    this.action.set(action);
    this.recommendation.set(action.startsWith('activate') ? 'approve' : 'reject');
    this.target.set('');
  }
  submit(event: Event, reason: HTMLInputElement, password: HTMLInputElement, code: HTMLInputElement) {
    event.preventDefault();
    void this.store.change(
      this.action(),
      this.recommendation(),
      reason.value.trim(),
      password.value,
      code.value,
      this.target() || undefined,
    );
    password.value = '';
    code.value = '';
    this.prepare('');
  }
}
