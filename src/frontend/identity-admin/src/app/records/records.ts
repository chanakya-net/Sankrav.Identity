import { publicKeyMatches } from './public-key';
import {
  ChangeDetectionStrategy,
  Component,
  computed,
  inject,
  input,
  signal,
  type OnChanges,
  type OnDestroy,
} from '@angular/core';
import { TranslocoPipe } from '@jsverse/transloco';
import { IbButtonDirective } from '@identity/ui';
import type { Change, Row } from '../core/contracts';
import type { Area } from '../core/workspaces';
import { Session } from '../core/session';
import { RecordsStore } from './records.store';

@Component({
  selector: 'identity-records',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [IbButtonDirective, TranslocoPipe],
  providers: [RecordsStore],
  templateUrl: './records.html',
})
export class Records implements OnChanges, OnDestroy {
  readonly store = inject(RecordsStore);
  private readonly session = inject(Session);
  readonly area = input.required<Area>();
  readonly edit = signal<Change | null>(null);
  readonly allowed = computed(() => this.session.can(this.area().key + '.manage'));
  readonly row = signal<Row | null>(null);
  readonly confirmed = signal(false);
  readonly invalidKey = computed(() => {
    const action = this.edit();
    return action?.publicJwk && !publicKeyMatches(action.publicJwk, action.id.slice(6));
  });
  readonly canSubmit = computed(() => this.confirmed() && this.validate(this.edit()));
  private cursor?: string;
  prior: (string | undefined)[] = [];
  ngOnChanges() {
    this.cursor = undefined;
    this.prior = [];
    this.load();
  }
  ngOnDestroy() {
    this.store.cancel();
  }
  next(cursor: string) {
    this.prior.push(this.cursor);
    this.cursor = cursor;
    this.load();
  }
  previous() {
    this.cursor = this.prior.pop();
    this.load();
  }
  load() {
    this.cancel();
    void this.store.load(this.area().key, this.cursor);
  }
  cancel() {
    this.row.set(null);
    this.edit.set(null);
    this.confirmed.set(false);
  }
  prepare(action: string, row?: Row, registry = 'oidc') {
    if (!this.allowed() || this.store.busy() || this.store.pending()) return;
    this.confirmed.set(false);
    this.row.set(row ?? null);
    this.edit.set({
      id: row?.id ?? registry + ':',
      version: row?.version ?? 'new',
      action,
      reason: '',
      operationId: crypto.randomUUID(),
    });
  }
  set(values: Partial<Change>) {
    this.confirmed.set(false);
    this.edit.update((cmd) => (cmd ? { ...cmd, ...values } : null));
  }
  submit() {
    const cmd = this.edit();
    if (!this.canSubmit() || !cmd || !this.allowed()) return;
    this.cancel();
    this.cursor = undefined;
    this.prior = [];
    void this.store.update(this.area().key, cmd);
  }
  private validate(cmd: Change | null) {
    if (!cmd || cmd.reason.trim().length < 4 || /@|:\/\//.test(cmd.reason)) return false;
    if (cmd.action === 'replay') return this.rangeValid(cmd);
    if (cmd.action === 'register-next') {
      if (!/^(event|oidc):[a-zA-Z0-9_-]{1,64}$/.test(cmd.id)) return false;
      return !cmd.id.startsWith('event:') || publicKeyMatches(cmd.publicJwk, cmd.id.slice(6));
    }
    return cmd.action !== 'deny' || this.row()?.status !== 'Current' || Boolean(cmd.replacement?.trim());
  }
  private rangeValid(cmd: Change) {
    const { from, to } = cmd;
    return (
      !!from &&
      !!to &&
      Number.isSafeInteger(from) &&
      Number.isSafeInteger(to) &&
      from > 0 &&
      to >= from &&
      to - from < 500
    );
  }
}
