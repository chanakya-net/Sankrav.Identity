import {
  ChangeDetectionStrategy,
  Component,
  computed,
  effect,
  inject,
  signal,
  type OnDestroy,
  type OnInit,
} from '@angular/core';
import { DatePipe, NgTemplateOutlet } from '@angular/common';
import { TranslocoDirective, TranslocoPipe } from '@jsverse/transloco';
import { IbButtonDirective } from '@identity/ui';
import { Session } from '../core/session';
import { DraftsStore } from './drafts.store';
import { ApplicationsOverview } from './overview';
import { ReceiverImpact } from './receiver-impact';
import { SetupEditor } from './editor';
import { PublishingSummary } from './summary';
import { TestSignIn } from './test-sign-in';
import { actionOptions, canTestSignIn, stepFor, editableRevision, grants, type Action } from './publishing';

@Component({
  selector: 'identity-registration-drafts',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [
    IbButtonDirective,
    TranslocoPipe,
    TranslocoDirective,
    SetupEditor,
    ApplicationsOverview,
    PublishingSummary,
    ReceiverImpact,
    TestSignIn,
    DatePipe,
    NgTemplateOutlet,
  ],
  providers: [DraftsStore],
  templateUrl: './drafts.html',
  styleUrl: './publishing.css',
})
export class RegistrationDrafts implements OnInit, OnDestroy {
  readonly store = inject(DraftsStore);
  readonly session = inject(Session);
  readonly choice = signal<Action | null>(null);
  readonly steps = [1, 2, 3, 4, 5, 6, 7, 8];
  readonly step = computed(() => {
    const setup = this.store.setup();
    return setup ? stepFor(setup) : 0;
  });
  readonly options = computed(() => {
    const setup = this.store.setup();
    if (!setup) return [];
    return actionOptions(setup).filter(
      (a) => this.session.can(grants[a]) && (a !== 'recover' || this.store.index()?.global),
    );
  });
  readonly canTestSignIn = canTestSignIn;
  readonly editableRevision = editableRevision;
  private timer = 0;
  private delay = 1500;
  private readonly actionError = computed(() => (this.store.dirty() ? '' : this.store.error()));
  constructor() {
    effect(() => {
      if (this.actionError() || this.step())
        requestAnimationFrame(() => document.querySelector<HTMLElement>('[data-publishing-focus]')?.focus());
    });
  }
  ngOnInit() {
    const state = history.state;
    const id =
      state?.operator === this.session.current()?.id && /^[a-f0-9-]{36}$/.test(state?.setup) ? state.setup : '';
    void this.store.load(id);
    this.schedule();
  }
  private schedule() {
    this.timer = window.setTimeout(() => {
      const setup = this.store.setup();
      if (
        document.visibilityState === 'visible' &&
        setup?.review &&
        !this.choice() &&
        setup.review.decision.state !== 'live'
      ) {
        void this.store.load(setup.id, true);
        this.delay = Math.min(8000, this.delay * 1.4);
      } else this.delay = 1500;
      this.schedule();
    }, this.delay);
  }
  ngOnDestroy() {
    window.clearTimeout(this.timer);
    void this.store.flush();
  }
  decide(event: Event, action: Action, reason: string, password: HTMLInputElement, code: HTMLInputElement) {
    event.preventDefault();
    const proof = { password: password.value, code: code.value };
    password.value = '';
    code.value = '';
    this.choice.set(null);
    void this.store.decide(action, reason, proof);
  }
}
