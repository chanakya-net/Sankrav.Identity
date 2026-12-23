import { ChangeDetectionStrategy, Component, computed, inject } from '@angular/core';
import { DatePipe, NgTemplateOutlet } from '@angular/common';
import { TranslocoDirective } from '@jsverse/transloco';
import { IbButtonDirective } from '@identity/ui';
import { LucideChevronRight } from '@lucide/angular';
import { Session } from '../core/session';
import { DraftsStore } from './drafts.store';
import { stateTone } from './publishing';

@Component({
  selector: 'identity-applications-overview',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [IbButtonDirective, TranslocoDirective, DatePipe, NgTemplateOutlet, LucideChevronRight],
  templateUrl: './overview.html',
})
export class ApplicationsOverview {
  readonly store = inject(DraftsStore);
  readonly session = inject(Session);
  readonly empty = computed(() => {
    const index = this.store.index();
    return !index?.products.length && !index?.items.length;
  });
  readonly open = computed(() => this.rows(false));
  readonly released = computed(() => this.rows(true));
  private rows(closed: boolean) {
    const items = this.store.index()?.items ?? [];
    return items.filter((item) => item.closed === closed).map((item) => ({ ...item, tone: stateTone(item.state) }));
  }
}
