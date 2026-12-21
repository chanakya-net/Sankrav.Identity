import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { TranslocoDirective } from '@jsverse/transloco';
import { receiverImpact, type Product, type Fields } from './publishing';

@Component({
  selector: 'identity-receiver-impact',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [TranslocoDirective],
  templateUrl: './receiver-impact.html',
  styleUrl: './publishing.css',
})
export class ReceiverImpact {
  readonly fields = input.required<Fields>();
  readonly policy = input.required<Product>();
  readonly changes = computed(() => receiverImpact(this.policy(), this.fields()));
}
