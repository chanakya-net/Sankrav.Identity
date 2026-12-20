import { ChangeDetectionStrategy, Component, DestroyRef, inject, signal, computed } from '@angular/core';
import { IbButtonDirective } from '@identity/ui';
import { TranslocoPipe } from '@jsverse/transloco';
import { Session } from '../core/session';
import { DeliveryStore, validReplay } from './delivery.store';

@Component({
  selector: 'identity-delivery',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [IbButtonDirective, TranslocoPipe],
  providers: [DeliveryStore],
  templateUrl: './delivery.html',
})
export class Delivery {
  readonly store = inject(DeliveryStore);
  readonly session = inject(Session);
  readonly from = signal(0);
  readonly to = signal(0);
  readonly canReview = computed(
    () => !!this.store.product() && this.session.can('events.manage') && validReplay(this.from(), this.to()),
  );
  readonly metrics = [
    'loginFailures',
    'lockouts',
    'redemptions',
    'redemptionP95Ms',
    'statusP95Ms',
    'statusP99Ms',
    'smsAttempts',
    'keyMisses',
    'limiterAvailable',
    'syntheticLogin',
    'auditVerified',
  ];
  readonly now = signal(Date.now());
  readonly stale = computed(() => {
    const observed = this.store.summary()?.observed;
    return !observed || this.now() - Date.parse(observed) >= 120000;
  });
  readonly sample = computed(() => {
    const value = this.store.summary()?.sample;
    if (!value || this.stale() || this.now() - Date.parse(value.observed) >= value.windowSeconds * 2000) return null;
    return value;
  });
  constructor() {
    const timer = window.setInterval(() => this.now.set(Date.now()), 5000);
    inject(DestroyRef).onDestroy(() => window.clearInterval(timer));
    void this.store.loadSummary();
  }
  search(event: Event, product: HTMLInputElement) {
    event.preventDefault();
    void this.store.history(product.value.trim());
  }
  review(event: Event) {
    event.preventDefault();
    void this.store.review(this.from(), this.to());
  }
}
