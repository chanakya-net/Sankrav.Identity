import {
  ChangeDetectionStrategy,
  Component,
  ElementRef,
  computed,
  inject,
  signal,
  viewChild,
  type OnInit,
} from '@angular/core';
import { IbButtonDirective } from '@identity/ui';
import { TranslocoDirective, TranslocoPipe } from '@jsverse/transloco';
import { focusAfterRender } from '../core/focus';
import { Session } from '../core/session';
import { PoliciesStore } from './policies.store';

@Component({
  selector: 'identity-session-policy',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [IbButtonDirective, TranslocoDirective, TranslocoPipe],
  providers: [PoliciesStore],
  templateUrl: './policies.html',
})
export class SessionPolicy implements OnInit {
  readonly store = inject(PoliciesStore);
  readonly session = inject(Session);
  readonly review = signal<string | null>(null);
  readonly open = signal(false);
  private readonly focus = focusAfterRender();
  private readonly heading = viewChild<ElementRef<HTMLElement>>('heading');
  private readonly approval = viewChild<ElementRef<HTMLElement>>('approval');
  private readonly opener = viewChild('opener', { read: ElementRef<HTMLElement> });
  readonly visible = computed(() => this.session.can('policies.read'));

  ngOnInit() {
    if (this.visible()) void this.store.load();
  }

  length(hours: number) {
    const days = hours % 24 === 0;
    const count = days ? hours / 24 : hours;
    return { count, key: (days ? 'day' : 'hour') + (count === 1 ? '' : 's') };
  }

  toggle() {
    if (!this.store.busy()) this.open.update((open) => !open);
  }

  async propose(event: SubmitEvent, hours: number, reason: string) {
    event.preventDefault();
    await this.store.propose(hours, reason);
    if (this.store.error()) return;
    this.open.set(false);
    this.focus(this.opener);
  }

  openReview(id: string) {
    if (this.store.busy()) return;
    this.review.set(id);
    this.focus(this.approval);
  }

  closeReview() {
    this.review.set(null);
    this.focus(this.heading);
  }

  async approve(event: SubmitEvent, id: string) {
    event.preventDefault();
    const form = event.target as HTMLFormElement;
    const data = new FormData(form);
    const reason = String(data.get('reason') ?? '');
    const password = String(data.get('password') ?? '');
    const code = String(data.get('code') ?? '');
    for (const input of form.querySelectorAll<HTMLInputElement>('[name="password"], [name="code"]')) input.value = '';
    await this.store.approve(id, reason, password, code);
    if (!this.store.error()) this.closeReview();
  }
}
