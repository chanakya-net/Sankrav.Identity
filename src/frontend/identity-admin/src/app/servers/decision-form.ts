import { DatePipe } from '@angular/common';
import { ChangeDetectionStrategy, Component, inject, input, output, type OnInit } from '@angular/core';
import { TranslocoDirective, TranslocoPipe } from '@jsverse/transloco';
import { IbButtonDirective } from '@identity/ui';
import { DecisionStore } from './decision.store';
import type { Choice } from './decision';
import type { Server } from './server';

@Component({
  selector: 'identity-server-decision',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [DatePipe, IbButtonDirective, TranslocoDirective, TranslocoPipe],
  providers: [DecisionStore],
  templateUrl: './decision-form.html',
  styleUrl: './servers.css',
})
export class DecisionForm implements OnInit {
  readonly store = inject(DecisionStore);
  readonly choice = input.required<Choice>();
  readonly servers = input.required<Server[]>();
  readonly done = output<string>();
  ngOnInit() {
    this.focus('h2');
  }
  async submit(event: Event, reference: string, password: HTMLInputElement, code: HTMLInputElement) {
    event.preventDefault();
    const outcome = this.store.submit(this.choice(), reference, password.value, code.value);
    password.value = '';
    code.value = '';
    this.finish(await outcome);
  }
  async retry() {
    this.finish(await this.store.retryLast(this.choice().request.id));
  }
  private finish(status?: string) {
    if (status) this.done.emit(status);
    else this.focus('[role="alert"]');
  }
  private focus(selector: string) {
    requestAnimationFrame(() => document.querySelector<HTMLElement>('identity-server-decision ' + selector)?.focus());
  }
}
