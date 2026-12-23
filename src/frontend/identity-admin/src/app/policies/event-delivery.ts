import {
  ChangeDetectionStrategy,
  Component,
  DestroyRef,
  ElementRef,
  Injector,
  afterNextRender,
  computed,
  inject,
  signal,
  viewChild,
} from '@angular/core';
import { DatePipe } from '@angular/common';
import { TranslocoPipe } from '@jsverse/transloco';
import { IbButtonDirective } from '@identity/ui';
import { Session } from '../core/session';
import { DeliverySettingStore, type ChangeInterval } from './event-delivery.store';

export function validMinutes(value: string) {
  return /^[0-9]+$/.test(value) && Number(value) > 0 && Number(value) <= 2147483647;
}

@Component({
  selector: 'identity-event-delivery',
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './event-delivery.html',
  imports: [IbButtonDirective, TranslocoPipe, DatePipe],
  providers: [DeliverySettingStore],
})
export class EventDelivery {
  readonly store = inject(DeliverySettingStore);
  readonly session = inject(Session);
  readonly open = signal(false);
  private readonly injector = inject(Injector);
  private readonly opener = viewChild('opener', { read: ElementRef<HTMLButtonElement> });
  readonly draft = signal<{ version: number; value: string } | null>(null);
  readonly reason = signal('');
  readonly review = signal<ChangeInterval | null>(null);
  readonly value = computed(() => this.draft()?.value ?? String(this.store.current()?.idleFallbackMinutes ?? ''));
  readonly valid = computed(() => validMinutes(this.value()));
  readonly stale = computed(() => this.draft() !== null && this.draft()?.version !== this.store.current()?.version);
  readonly ready = computed(() => {
    const reason = this.reason().trim();
    return (
      this.valid() &&
      !this.stale() &&
      !this.store.busy() &&
      !this.store.unavailable() &&
      Number(this.value()) !== this.store.current()?.idleFallbackMinutes &&
      reason.length >= 4 &&
      !/@|:\/\//.test(reason)
    );
  });

  constructor() {
    const destroy = inject(DestroyRef);
    let timer: number;
    const poll = async () => {
      if (!document.hidden) await this.store.refresh();
      if (destroy.destroyed) return;
      const state = this.store.current();
      const pending = state && state.applied < state.expected;
      timer = window.setTimeout(() => void poll(), pending ? 2000 : 10000);
    };
    void poll();
    destroy.onDestroy(() => window.clearTimeout(timer));
  }

  edit(value: string) {
    const current = this.store.current();
    if (current) this.draft.set({ version: this.draft()?.version ?? current.version, value });
  }

  toggle() {
    if (this.store.busy()) return;
    this.cancel();
    this.open.update((open) => !open);
  }

  cancel() {
    this.review.set(null);
    this.reason.set('');
    this.draft.set(null);
  }

  prepare() {
    const draft = this.draft();
    if (!this.ready() || !draft) return;
    this.review.set({
      idleFallbackMinutes: Number(this.value()),
      expectedVersion: draft.version,
      operationId: crypto.randomUUID(),
      reason: this.reason().trim(),
    });
  }

  async confirm(event: SubmitEvent, change: ChangeInterval) {
    event.preventDefault();
    if (this.review() !== change || !this.ready()) return;
    const form = event.target as HTMLFormElement;
    const data = new FormData(form);
    form.reset();
    await this.store.save(change, { password: String(data.get('password')), code: String(data.get('code')) });
    if (this.store.notice() !== 'saved' && !this.store.pending()) return;
    this.cancel();
    this.open.set(false);
    // The button is absent while a save is pending, so wait until it is back.
    afterNextRender(() => this.opener()?.nativeElement.focus(), { injector: this.injector });
  }
}
