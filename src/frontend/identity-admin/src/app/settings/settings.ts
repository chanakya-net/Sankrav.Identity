import { DatePipe } from '@angular/common';
import { ChangeDetectionStrategy, Component, computed, input, output } from '@angular/core';
import { IbButtonDirective } from '@identity/ui';
import { TranslocoPipe } from '@jsverse/transloco';
import type { Row } from '../core/contracts';

const groups = [
  { key: 'signin', ids: ['passkeys', 'mfa_enrollment_available', 'mfa_customer_mandatory'] },
  { key: 'delivery', ids: ['event_delivery', 'sms_delivery'] },
  { key: 'cases', ids: ['recovery_activation', 'closure_processing'] },
  { key: 'emergency', ids: ['client_emergency_disable'] },
];
const known = new Set(groups.flatMap((group) => group.ids));

function present(row: Row) {
  const lines = row.detail.split('\n');
  const updated = lines.find((line) => line.startsWith('Updated ')) ?? '';
  const on = row.status === 'On';
  const active = row.id === 'client_emergency_disable' ? 'bad' : 'good';
  return {
    row,
    on,
    tone: on ? active : '',
    help: known.has(row.id) ? 'featureSettings.help.' + row.id : '',
    description: lines[0],
    updated,
  };
}

/** Feature switches grouped by purpose. The parent reviews and confirms every change. */
@Component({
  selector: 'identity-settings',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [DatePipe, IbButtonDirective, TranslocoPipe],
  templateUrl: './settings.html',
})
export class Settings {
  readonly rows = input.required<readonly Row[]>();
  readonly editable = input(false);
  readonly chosen = output<{ action: string; row: Row }>();
  readonly refresh = output();
  readonly groups = computed(() => {
    const rows = this.rows();
    const listed = groups.map((group) => ({
      key: group.key,
      items: group.ids.flatMap((id) => rows.filter((row) => row.id === id)).map(present),
    }));
    const other = { key: 'other', items: rows.filter((row) => !known.has(row.id)).map(present) };
    return [...listed, other].filter((group) => group.items.length);
  });
}
