import { ChangeDetectionStrategy, Component, computed, inject, input } from '@angular/core';
import { TranslocoDirective } from '@jsverse/transloco';
import { IbButtonDirective } from '@identity/ui';
import { Session } from '../core/session';
import { DraftsStore } from './drafts.store';
import { TestLinkStore } from './test-link.store';
import { canTestSignIn, grants, testSteps, type Setup } from './publishing';

@Component({
  selector: 'identity-test-sign-in',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [IbButtonDirective, TranslocoDirective],
  providers: [TestLinkStore],
  templateUrl: './test-sign-in.html',
  styleUrl: './publishing.css',
})
export class TestSignIn {
  readonly setup = input.required<Setup>();
  readonly store = inject(DraftsStore);
  readonly links = inject(TestLinkStore);
  private readonly session = inject(Session);
  readonly steps = testSteps;
  readonly test = computed(() => this.setup().review?.test ?? null);
  readonly allowed = computed(() => canTestSignIn(this.setup()) && this.session.can(grants.activate));
  readonly link = computed(() => (this.allowed() && !this.test()?.opened ? this.links.url() : ''));
  /** An abandoned test can be replaced, but not one that is only waiting for the last message. */
  readonly startable = computed(() => this.allowed() && !this.link() && !(this.test()?.open && this.test()?.closed));

  prepare() {
    const { id, review } = this.setup();
    if (review) void this.links.start(id, review.decision.id);
  }
}
