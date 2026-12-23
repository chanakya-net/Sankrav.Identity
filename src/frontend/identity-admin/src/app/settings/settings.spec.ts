import { TestBed } from '@angular/core/testing';
import { TranslocoTestingModule } from '@jsverse/transloco';
import { describe, expect, it } from 'vitest';
import type { Row } from '../core/contracts';
import { Settings } from './settings';

function setup(rows: Row[], editable = true) {
  TestBed.configureTestingModule({
    imports: [Settings, TranslocoTestingModule.forRoot({ langs: { en: {} } })],
  });
  const fixture = TestBed.createComponent(Settings);
  fixture.componentRef.setInput('rows', rows);
  fixture.componentRef.setInput('editable', editable);
  fixture.detectChanges();
  const buttons = [...(fixture.nativeElement as HTMLElement).querySelectorAll<HTMLButtonElement>('.setting button')];
  return { view: fixture.componentInstance, buttons };
}
function row(id: string, status = 'Off', detail = 'What it does\nUpdated 20 Dec 2026 UTC'): Row {
  return { id, title: id, value: 'operator', status, detail, actions: ['enable'] };
}
describe('Feature settings', () => {
  it('groups every setting once and keeps an unrecognized one visible', () => {
    const { view } = setup([row('sms_delivery'), row('new_switch'), row('passkeys')]);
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
    const tone = (item: Row) => setup([item]).view.groups()[0].items[0].tone;
    expect(tone(row('client_emergency_disable', 'On'))).toBe('bad');
    TestBed.resetTestingModule();
    expect(tone(row('client_emergency_disable'))).toBe('');
    TestBed.resetTestingModule();
    expect(tone(row('passkeys', 'On'))).toBe('good');
  });
  it('offers changes only to an operator who can make them', () => {
    const target = row('sms_delivery');
    expect(setup([target], false).buttons).toHaveLength(0);
    TestBed.resetTestingModule();
    const { view, buttons } = setup([target]);
    const chosen: unknown[] = [];
    view.chosen.subscribe((event) => chosen.push(event));
    expect(buttons).toHaveLength(1);
    buttons[0].click();
    expect(chosen).toEqual([{ action: 'enable', row: target }]);
  });
  it('replaces the change button with the decision while a request waits', () => {
    const rollout = {
      proposer: 'second',
      enable: true,
      reason: 'Pilot',
      evidence: 'ref-1',
      created: '2026-12-20T00:00:00Z',
    };
    const { view, buttons } = setup([{ ...row('passkeys'), actions: ['approve', 'reject'], rollout }]);
    const actions: string[] = [];
    view.chosen.subscribe((event) => actions.push(event.action));
    for (const button of buttons) button.click();
    expect(actions).toEqual(['approve', 'reject']);
  });
  it('offers no change for a setting that is fixed', () => {
    expect(setup([{ ...row('sms_delivery'), actions: [] }]).buttons).toHaveLength(0);
  });
});
