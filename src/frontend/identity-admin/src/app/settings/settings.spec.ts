import { TestBed } from '@angular/core/testing';
import { TranslocoTestingModule } from '@jsverse/transloco';
import { describe, expect, it } from 'vitest';
import type { Row } from '../core/contracts';
import { Settings } from './settings';

function setup(rows: Row[]) {
  TestBed.configureTestingModule({
    imports: [Settings, TranslocoTestingModule.forRoot({ langs: { en: {} } })],
  });
  const fixture = TestBed.createComponent(Settings);
  fixture.componentRef.setInput('rows', rows);
  fixture.componentRef.setInput('editable', true);
  return fixture.componentInstance;
}
function row(id: string, status = 'Off', detail = 'What it does\nUpdated 20 Dec 2026 UTC'): Row {
  return { id, title: id, value: 'operator', status, detail, actions: ['enable'] };
}
describe('Feature settings', () => {
  it('groups every setting once and keeps an unrecognized one visible', () => {
    const view = setup([row('sms_delivery'), row('new_switch'), row('passkeys')]);
    expect(view.groups().map((group) => [group.key, group.items.map((item) => item.row.id)])).toEqual([
      ['signin', ['passkeys']],
      ['delivery', ['sms_delivery']],
      ['other', ['new_switch']],
    ]);
    const other = view.groups()[2].items[0];
    expect(other.help).toBe('');
    expect(other.description).toBe('What it does');
  });
  it('warns only while the emergency shutdown is on', () => {
    const tone = (item: Row) => setup([item]).groups()[0].items[0].tone;
    expect(tone(row('client_emergency_disable', 'On'))).toBe('bad');
    TestBed.resetTestingModule();
    expect(tone(row('client_emergency_disable'))).toBe('');
    TestBed.resetTestingModule();
    expect(tone(row('passkeys', 'On'))).toBe('good');
  });
});
