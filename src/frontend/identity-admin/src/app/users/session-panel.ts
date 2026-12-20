import {
  ChangeDetectionStrategy,
  Component,
  type ElementRef,
  inject,
  input,
  viewChild,
  type OnDestroy,
} from '@angular/core';
import { DatePipe, SlicePipe } from '@angular/common';
import { TranslocoPipe } from '@jsverse/transloco';
import { IbButtonDirective } from '@identity/ui';
import { Session } from '../core/session';
import { SessionStore, type Device } from './session.store';

@Component({
  selector: 'identity-session-panel',
  changeDetection: ChangeDetectionStrategy.OnPush,
  providers: [SessionStore],
  imports: [DatePipe, SlicePipe, TranslocoPipe, IbButtonDirective],
  templateUrl: './session-panel.html',
})
export class SessionPanel implements OnDestroy {
  readonly account = input.required<string>();
  readonly store = inject(SessionStore);
  readonly session = inject(Session);
  readonly heading = viewChild<ElementRef<HTMLElement>>('heading');
  private origin?: HTMLElement;

  async inspect(device: Device, reason: string, trigger: HTMLElement) {
    this.origin = trigger;
    await this.store.inspect(this.account(), device, reason);
    requestAnimationFrame(() => this.heading()?.nativeElement.focus());
  }
  cancel() {
    this.store.cancel();
    void this.store.list(this.account()).then(() => {
      requestAnimationFrame(() => document.getElementById(this.origin?.id ?? '')?.focus());
    });
  }
  confirm(password: HTMLInputElement, code: HTMLInputElement) {
    void this.store.confirm(this.account(), password.value, code.value);
    password.value = '';
    code.value = '';
  }
  ngOnDestroy() {
    this.store.cancel();
  }
}
