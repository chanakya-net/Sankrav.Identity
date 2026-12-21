import { ChangeDetectionStrategy, Component, computed, inject, signal } from '@angular/core';
import { DatePipe } from '@angular/common';
import { TranslocoDirective } from '@jsverse/transloco';
import { IbButtonDirective } from '@identity/ui';
import { DraftsStore } from './drafts.store';
import { ReceiverImpact } from './receiver-impact';
import { PublishingSummary } from './summary';
import { issue, nameProblem, validDays } from './publishing';

@Component({
  selector: 'identity-setup-editor',
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './editor.html',
  imports: [TranslocoDirective, IbButtonDirective, PublishingSummary, ReceiverImpact, DatePipe],
  styleUrl: './publishing.css',
})
export class SetupEditor {
  readonly store = inject(DraftsStore);
  readonly discard = signal(false);
  readonly attempted = signal(false);
  readonly invalid = computed(() => {
    const setup = this.store.setup();
    if (!setup || !this.attempted()) return '';
    return issue(setup.fields, setup.step, this.target());
  });
  readonly unsavable = computed(() => {
    const setup = this.store.setup();
    return setup?.step === 1 ? nameProblem(setup.fields) : '';
  });
  readonly product = computed(() => {
    const setup = this.store.setup();
    if (!setup || setup.newProduct) return undefined;
    return this.store.index()?.products.find((p) => p.product === setup.fields.product);
  });
  readonly moving = signal(false);
  readonly directory = computed(() =>
    this.store
      .index()
      ?.directory.filter((d) =>
        this.product()
          ? d.workload === this.product()?.workload
          : !this.store.index()?.products.some((p) => p.workload === d.workload),
      ),
  );
  readonly target = computed(() => this.directory()?.find((d) => d.workload === this.store.setup()?.fields.workload));
  readonly choices = [
    ['boundEnrollment', 'boundHelp'],
    ['signInAfterSetup', 'signInHelp'],
    ['eventConfirmation', 'confirmationHelp'],
  ] as const;
  readonly publicPaths = [
    ['callbackPath', 'callbackHelp'],
    ['logoutPath', 'logoutHelp'],
  ] as const;
  readonly privatePaths = [
    ['eventPath', 'eventsHelp'],
    ['backchannelPath', 'logoutPrivateHelp'],
  ] as const;
  toggleInvitations(checked: boolean) {
    const days = this.store.setup()?.fields.invitationDays ?? 1;
    this.store.update({ invitations: checked, invitationDays: validDays(days) ? days : 1 });
  }
  set(key: string, value: string | boolean) {
    this.store.update({ [key]: value });
  }
  identifier(field: 'product' | 'clientId', input: HTMLInputElement) {
    const value = input.value.replace(/[A-Z]/g, (letter) => letter.toLowerCase());
    if (value !== input.value) {
      const caret = input.selectionStart;
      input.value = value;
      input.setSelectionRange(caret, caret);
    }
    if (field === 'clientId') {
      this.store.update({ clientId: value });
      return;
    }
    const old = this.store.setup()?.fields;
    const suffix = '-web-' + this.store.index()?.environment;
    const custom = old?.clientId && old.clientId !== old.product + suffix;
    const suggestion = value ? value + suffix : '';
    this.store.update({ product: value, clientId: custom ? old.clientId : suggestion });
  }
  select(workload: string) {
    const target = this.directory()?.find((d) => d.workload === workload);
    this.store.update({ workload, publicOrigin: target?.origins[0] ?? '', receiver: target?.receiver ?? '' });
  }
  async move(delta: number) {
    const setup = this.store.setup();
    if (!setup || this.moving()) return;
    this.attempted.set(delta > 0);
    if (this.invalid()) {
      requestAnimationFrame(() =>
        document.querySelector<HTMLElement>('identity-setup-editor [aria-invalid="true"], #invalid')?.focus(),
      );
      return;
    }
    this.moving.set(true);
    try {
      // Confirm name availability before leaving the fields that can correct a collision.
      if (setup.step === 1 && !(await this.store.flush())) return;
      if (this.store.setup()?.fields !== setup.fields) return;
      this.attempted.set(false);
      this.store.update({}, setup.step + delta);
      await this.store.flush();
    } finally {
      this.moving.set(false);
    }
  }
  async submit(event: Event, reason: string) {
    event.preventDefault();
    if (await this.store.flush()) await this.store.finish(reason, this.target()?.version);
  }
  async openServers() {
    const route = location.hash;
    const setup = this.store.setup();
    if (!setup || this.moving()) return;
    this.moving.set(true);
    try {
      if (!(await this.store.flush()) || location.hash !== route || this.store.setup()?.id !== setup.id) return;
      history.pushState({ draft: setup.id, operator: history.state?.operator }, '', '#/servers');
      window.dispatchEvent(new HashChangeEvent('hashchange'));
    } finally {
      this.moving.set(false);
    }
  }
  async refresh() {
    const id = this.store.setup()?.id;
    if (id && (await this.store.flush())) await this.store.load(id);
  }
}
