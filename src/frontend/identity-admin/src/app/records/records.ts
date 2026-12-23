import { DatePipe } from '@angular/common';
import { EventDelivery } from '../policies/event-delivery';
import { Audit } from '../operations/audit';
import { Delivery } from '../operations/delivery';
import { ReplayReviewStore } from '../operations/replay-review.store';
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
import { RegistrationDrafts } from '../registrations/drafts';
import { SessionPolicy } from '../policies/policies';
import { Settings } from '../settings/settings';

@Component({
  selector: 'identity-records',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [
    DatePipe,
    IbButtonDirective,
    TranslocoPipe,
    RegistrationDrafts,
    SessionPolicy,
    Settings,
    EventDelivery,
    Audit,
    Delivery,
  ],
  providers: [RecordsStore, ReplayReviewStore],
  templateUrl: './records.html',
})
export class Records implements OnChanges, OnDestroy {
  readonly store = inject(RecordsStore);
  readonly replayReview = inject(ReplayReviewStore);
  private readonly session = inject(Session);
  readonly area = input.required<Area>();
  readonly edit = signal<Change | null>(null);
  readonly global = computed(() => this.session.current()?.productScopes?.includes('*'));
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
    this.replayReview.clear();
    this.row.set(null);
    this.edit.set(null);
    this.confirmed.set(false);
  }
  canPrepare(action: string) {
    return !['hold', 'release'].includes(action) || this.session.can('applications.emergency');
  }
  prepare(action: string, row?: Row, registry = 'oidc') {
    if (!this.allowed() || !this.canPrepare(action) || this.store.busy() || this.store.pending()) return;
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
    if (values.from !== undefined || values.to !== undefined) this.replayReview.clear();
    this.edit.update((cmd) => (cmd ? { ...cmd, ...values } : null));
  }
  submit(password: HTMLInputElement, code: HTMLInputElement) {
    const cmd = this.edit();
    if (!this.canSubmit() || !cmd || !this.allowed()) return;
    this.cancel();
    this.cursor = undefined;
    this.prior = [];
    const proof = { password: password.value, code: code.value };
    password.value = '';
    code.value = '';
    void this.store.update(this.area().key, cmd, proof);
  }
  private validKey(cmd: Change) {
    return (
      /^(event|oidc):[a-zA-Z0-9_-]{1,64}$/.test(cmd.id) &&
      (!cmd.id.startsWith('event:') || publicKeyMatches(cmd.publicJwk, cmd.id.slice(6)))
    );
  }
  private validate(cmd: Change | null) {
    if (!cmd || cmd.reason.trim().length < 4 || /@|:\/\//.test(cmd.reason)) return false;
    if (['request-on', 'request-off'].includes(cmd.action)) {
      return /^[a-zA-Z0-9._-]{4,100}$/.test(cmd.replacement ?? '');
    }
    if (cmd.action === 'invitation-limit') return this.validLimit(cmd.invitationDays);
    if (cmd.action === 'replay') return this.rangeValid(cmd) && this.replayReview.matches(cmd);
    if (cmd.action === 'register-next') return this.validKey(cmd);
    return cmd.action !== 'deny' || this.row()?.status !== 'Current' || Boolean(cmd.replacement?.trim());
  }
  private validLimit(days?: number) {
    return (
      days !== undefined && Number.isInteger(days) && days >= 1 && days <= 30 && days !== this.row()?.invitationDays
    );
  }
  previewReplay() {
    const command = this.edit();
    if (command && this.rangeValid(command)) void this.replayReview.review(command);
  }
  rangeValid(cmd: Change) {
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
