import { CustodyPanel } from '../cases/custody-panel';
import { SessionPanel } from './session-panel';
import { productName } from '../core/labels';
import { TitleCasePipe, SlicePipe } from '@angular/common';
import { ChangeDetectionStrategy, Component, computed, inject, signal } from '@angular/core';
import { TranslocoPipe } from '@jsverse/transloco';
import {
  LucideSearch,
  LucideChevronRight,
  LucideLockKeyhole,
  LucideLockKeyholeOpen,
  LucideMonitorSmartphone,
  LucideStore,
  LucideWrench,
  LucideCircleCheck,
  LucideBan,
  LucideArrowUpRight,
  LucideAppWindow,
} from '@lucide/angular';
import { IbButtonDirective } from '@identity/ui';
import { Session } from '../core/session';
import type { AccountState, Transition } from '../core/contracts';
import { DirectoryStore } from './directory.store';
import { DirectoryService } from './directory.service';
import { Transitions } from './transition.service';

type Action = Transition['action'];
@Component({
  selector: 'identity-users',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [
    CustodyPanel,
    SessionPanel,
    SlicePipe,
    TitleCasePipe,
    TranslocoPipe,
    IbButtonDirective,
    LucideSearch,
    LucideChevronRight,
    LucideLockKeyhole,
    LucideLockKeyholeOpen,
    LucideMonitorSmartphone,
    LucideStore,
    LucideWrench,
    LucideCircleCheck,
    LucideBan,
    LucideArrowUpRight,
    LucideAppWindow,
  ],
  providers: [DirectoryStore, DirectoryService, Transitions],
  templateUrl: './user-access.html',
  host: { '(window:keydown)': 'shortcut($event)' },
})
export class Directory {
  readonly rings = Array.from({ length: 34 }, (_, i) => {
    const n = i - 10;
    return (
      `M ${10 - n * 3} 200 C ${125 - n * 2} 100 ${28 - n * 3} ${32 - n * 4} 137 ${24 - n * 3}` +
      ` S ${175 + n * 3} ${178 - n * 3} 230 ${130 - n * 5}`
    );
  });
  readonly directory = inject(DirectoryService);
  readonly store = this.directory.store;
  private readonly session = inject(Session);
  readonly transition = inject(Transitions);
  readonly review = signal<Action | null>(null);
  readonly reason = signal('');
  readonly confirmation = signal('');
  readonly selectedContact = signal('');
  readonly connected = computed(
    () => this.store.person()?.products.map((id) => ({ id, label: productName(id) })) ?? [],
  );
  readonly target = computed(() => this.store.person()?.contacts.find((c) => c.id === this.selectedContact()));
  readonly canInspect = computed(() => this.session.can('sessions.read'));
  readonly canAudit = computed(() => this.session.can('audit.read'));
  readonly canWithdraw = computed(() => this.session.can('users.withdraw-contact-verification'));
  readonly primary = computed(() => (this.store.person()?.state === 'disabled' ? 'enable' : 'disable'));
  readonly canChange = computed(() => this.session.can('users.' + this.primary()));
  readonly valid = computed(
    () =>
      this.reason().trim().length >= 4 &&
      !/@|:\/\//.test(this.reason()) &&
      (this.review() !== 'close' || this.confirmation() === this.store.person()?.id) &&
      (this.review() !== 'withdraw-contact-verification' || this.target()?.verified),
  );
  clear() {
    this.review.set(null);
    this.reason.set('');
    this.selectedContact.set('');
    this.confirmation.set('');
  }
  begin(action: Action, contact = '') {
    this.clear();
    this.review.set(action);
    this.selectedContact.set(contact);
  }
  select(id: string) {
    if (this.store.locked()) return;
    this.clear();
    this.store.update({ selected: id, notice: '' });
    if (window.innerWidth < 1080) document.getElementById('details')?.focus();
  }
  filter(query: string, status: AccountState | 'all' = this.store.status(), delay = 240) {
    this.clear();
    this.directory.filter(query, status, delay);
  }
  shortcut(e: KeyboardEvent) {
    if (
      e.key === '/' &&
      !e.ctrlKey &&
      !e.altKey &&
      !e.metaKey &&
      !['SELECT', 'INPUT', 'TEXTAREA'].includes((e.target as HTMLElement).tagName)
    ) {
      e.preventDefault();
      document.querySelector<HTMLInputElement>('input[type=search]')?.focus();
    }
    if (e.key === 'Escape' && !this.store.locked()) this.clear();
  }
  submit(password: HTMLInputElement, code: HTMLInputElement) {
    const p = this.store.person();
    const action = this.review();
    if (!action || !this.valid() || this.store.locked() || !p || !this.session.can('users.' + action)) return;
    const command = {
      id: p.id,
      revision: p.revision,
      operationId: crypto.randomUUID(),
      action,
      reason: this.reason().trim(),
      contactId: this.target()?.id,
    };
    const proof = { password: password.value, code: code.value };
    password.value = '';
    code.value = '';
    this.clear();
    void this.transition.resolve(command, false, proof);
  }
}
