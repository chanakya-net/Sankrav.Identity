import { ChangeDetectionStrategy, Component, input } from '@angular/core';
import { TranslocoDirective } from '@jsverse/transloco';
import type { Fields } from './publishing';

@Component({
  selector: 'identity-publishing-summary',
  imports: [TranslocoDirective],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './summary.html',
  styleUrl: './publishing.css',
})
export class PublishingSummary {
  readonly fields = input.required<Fields>();
  readonly options = [
    'sharedDevice',
    'invitations',
    'boundEnrollment',
    'signInAfterSetup',
    'eventConfirmation',
  ] as const;
}
