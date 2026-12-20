import { NgComponentOutlet } from '@angular/common';
import { TranslocoPipe } from '@jsverse/transloco';
import { type Type, ChangeDetectionStrategy, Component, computed, inject, signal, resource } from '@angular/core';
import { LucideDynamicIcon, LucideCircleUserRound } from '@lucide/angular';
import { IbThemeToggleComponent, IbButtonDirective } from '@identity/ui';
import { Session } from './core/session';
import { areas, available } from './core/workspaces';

@Component({
  selector: 'identity-admin',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [
    TranslocoPipe,
    LucideDynamicIcon,
    LucideCircleUserRound,
    IbThemeToggleComponent,
    IbButtonDirective,
    NgComponentOutlet,
  ],
  templateUrl: './main-shell.html',
  host: { '(window:hashchange)': 'navigate()', '(window:pageshow)': 'resume($event)' },
})
export class MainShell {
  readonly session = inject(Session);
  readonly nav = computed(() => areas.filter((a) => this.session.can(a.key + '.read')));
  readonly route = signal(location.hash.slice(2));
  readonly area = computed(() => available(this.session.current()?.grants ?? [], this.route()));
  readonly feature = resource({
    params: () => this.area()?.key,
    loader: async ({ params }): Promise<Type<unknown>> => {
      if (params === 'users') return (await import('./users/user-access')).Directory;
      if (params === 'operators' || params === 'roles') return (await import('./operators/operators')).Operators;
      if (params === 'cases') return (await import('./cases/cases')).Cases;
      return (await import('./records/records')).Records;
    },
  });
  readonly arguments = computed(() =>
    ['users', 'cases'].includes(this.area()?.key ?? '') ? {} : { area: this.area() },
  );
  readonly portal = computed(() => {
    const origin = this.session.current()?.accountOrigin;
    if (!origin) return null;
    try {
      const url = new URL(origin);
      return url.protocol === 'https:' ? url.origin + '/Account' : null;
    } catch {
      return null;
    }
  });
  constructor() {
    void this.session.restore();
  }
  navigate() {
    this.route.set(location.hash.slice(2));
  }
  resume(event: PageTransitionEvent) {
    if (event.persisted) {
      this.session.expire();
      void this.session.restore();
    }
  }
  submit(event: Event, name: HTMLInputElement, password: HTMLInputElement, code: HTMLInputElement) {
    event.preventDefault();
    void this.session.login(name.value.trim(), password.value, code.value);
    password.value = '';
    code.value = '';
  }
}
