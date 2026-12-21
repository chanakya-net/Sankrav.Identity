import { ChangeDetectionStrategy, Component, inject } from '@angular/core';
import { TranslocoDirective, TranslocoPipe } from '@jsverse/transloco';
import { IbButtonDirective } from '@identity/ui';
import { EnrollmentStore } from './enrollment.store';

@Component({
  selector: 'identity-operator-setup',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [TranslocoDirective, TranslocoPipe, IbButtonDirective],
  providers: [EnrollmentStore],
  templateUrl: './enrollment.html',
  styleUrl: './operator-workflow.css',
  host: { '(window:pagehide)': 'store.clear()' },
})
export class Enrollment {
  readonly store = inject(EnrollmentStore);

  start(event: Event, name: string, first: HTMLInputElement, second: HTMLInputElement) {
    event.preventDefault();
    void this.store.submit({
      name: name.trim(),
      first: first.value.trim().toUpperCase(),
      second: second.value.trim().toUpperCase(),
    });
    first.value = '';
    second.value = '';
  }

  finish(event: Event, password: HTMLInputElement, repeat: HTMLInputElement, code: HTMLInputElement) {
    event.preventDefault();
    if (password.value !== repeat.value) this.store.mismatch();
    else void this.store.submit({ password: password.value, code: code.value });
    password.value = '';
    repeat.value = '';
    code.value = '';
  }
}
