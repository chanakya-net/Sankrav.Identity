import { ChangeDetectionStrategy, Component, computed, inject, signal, type OnInit } from '@angular/core';
import { IbButtonDirective } from '@identity/ui';
import { Session } from '../core/session';
import { PoliciesStore } from './policies.store';

@Component({
  selector: 'identity-session-policy',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [IbButtonDirective],
  providers: [PoliciesStore],
  templateUrl: './policies.html',
})
export class SessionPolicy implements OnInit {
  readonly store = inject(PoliciesStore);
  readonly session = inject(Session);
  readonly review = signal<string | null>(null);
  readonly visible = computed(() => this.session.can('policies.read'));

  ngOnInit() {
    if (this.visible()) void this.store.load();
  }

  approve(event: SubmitEvent, id: string) {
    event.preventDefault();
    const form = event.target as HTMLFormElement;
    const data = new FormData(form);
    const reason = String(data.get('reason') ?? '');
    const password = String(data.get('password') ?? '');
    const code = String(data.get('code') ?? '');
    form.reset();
    this.review.set(null);
    void this.store.approve(id, reason, password, code);
  }
}
