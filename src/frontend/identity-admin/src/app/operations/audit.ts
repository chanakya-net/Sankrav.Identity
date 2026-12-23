import { ChangeDetectionStrategy, Component, inject, signal } from '@angular/core';
import { DatePipe } from '@angular/common';
import { IbButtonDirective } from '@identity/ui';
import { TranslocoPipe } from '@jsverse/transloco';
import { Session } from '../core/session';
import { AuditStore, type AuditFilter, validFilter } from './audit.store';

@Component({
  selector: 'identity-audit',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [DatePipe, IbButtonDirective, TranslocoPipe],
  providers: [AuditStore],
  templateUrl: './audit.html',
})
export class Audit {
  readonly store = inject(AuditStore);
  readonly session = inject(Session);
  readonly invalid = signal(false);
  readonly from = new Date(Date.now() - 86_400_000).toISOString().slice(0, 16);
  readonly until = new Date(Date.now() + 60_000).toISOString().slice(0, 16);
  search(event: Event) {
    event.preventDefault();
    const fields = new FormData(event.target as HTMLFormElement);
    const value = (key: string) => String(fields.get(key) ?? '').trim();
    const filter: AuditFilter = {
      from: value('from') + ':00Z',
      until: value('until') + ':00Z',
      operator: value('operator') || undefined,
      action: value('action') || undefined,
      outcome: value('outcome') || undefined,
      correlation: value('correlation') || undefined,
      product: value('product') || undefined,
      target: value('target') || undefined,
    };
    this.invalid.set(!validFilter(filter));
    if (!this.invalid()) void this.store.search(filter);
  }
  next() {
    const filter = this.store.filter();
    const before = this.store.next();
    if (filter && before) void this.store.search(filter, before);
  }
}
