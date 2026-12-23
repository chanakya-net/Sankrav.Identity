import { TestBed } from '@angular/core/testing';
import { TranslocoTestingModule } from '@jsverse/transloco';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AdminApi, RequestFailure } from '../core/contracts';
import { Session } from '../core/session';
import { SessionPolicy } from './policies';

const draft = { id: 'draft', baseGeneration: 1, maxAgeHours: 24, reason: 'Shared desks', published: false };
const effective = { generation: 1, maxAgeHours: 2160, min: 1, max: 2160, items: [draft] };

async function setup() {
  const api = { request: vi.fn().mockResolvedValue(effective) };
  const session = { can: () => true, stepUp: vi.fn().mockResolvedValue({}), expire: vi.fn() };
  TestBed.configureTestingModule({
    imports: [SessionPolicy, TranslocoTestingModule.forRoot({ langs: { en: {} } })],
    providers: [
      { provide: AdminApi, useValue: api },
      { provide: Session, useValue: session },
    ],
  });
  const fixture = TestBed.createComponent(SessionPolicy);
  document.body.append(fixture.nativeElement as HTMLElement);
  await fixture.whenStable();
  return { api, session, fixture, view: fixture.componentInstance, page: fixture.nativeElement as HTMLElement };
}
afterEach(() => {
  TestBed.resetTestingModule();
  document.body.replaceChildren();
});
describe('Longest customer session', () => {
  it('states a length in whole days or hours', async () => {
    const { view } = await setup();
    expect(view.length(2160)).toEqual({ key: 'days', count: 90 });
    expect(view.length(24)).toEqual({ key: 'day', count: 1 });
    expect(view.length(100)).toEqual({ key: 'hours', count: 100 });
    expect(view.length(1)).toEqual({ key: 'hour', count: 1 });
  });
  it('keeps the form open after a failed request and closes it once recorded', async () => {
    const { api, view } = await setup();
    view.toggle();
    api.request.mockRejectedValueOnce(new RequestFailure(500));
    await view.propose(new SubmitEvent('submit'), 100, 'Shared desks');
    expect(view.open()).toBe(true);
    await view.propose(new SubmitEvent('submit'), 100, 'Shared desks');
    expect(view.open()).toBe(false);
  });
  it('blocks refresh and closing while a request is running', async () => {
    const { api, fixture, view, page } = await setup();
    view.toggle();
    let finish: (value: unknown) => void = () => undefined;
    api.request.mockReturnValueOnce(new Promise((resolve) => (finish = resolve)));
    const saving = view.propose(new SubmitEvent('submit'), 100, 'Shared desks');
    fixture.detectChanges();
    expect(page.querySelector<HTMLButtonElement>('.panel-head button')?.disabled).toBe(true);
    view.toggle();
    expect(view.open()).toBe(true);
    finish({});
    await saving;
  });
  it('moves focus into the approval form and back when it is cancelled', async () => {
    const { fixture, view, page } = await setup();
    view.openReview(draft.id);
    await fixture.whenStable();
    expect(document.activeElement).toBe(page.querySelector('input[name="reason"]'));
    view.closeReview();
    await fixture.whenStable();
    expect(document.activeElement).toBe(page.querySelector('h2'));
  });
  it('keeps the approval reason but clears credentials after a rejected code', async () => {
    const { session, fixture, view, page } = await setup();
    view.openReview(draft.id);
    await fixture.whenStable();
    const form = page.querySelector('details form') as HTMLFormElement;
    for (const input of form.querySelectorAll<HTMLInputElement>('[name]')) input.value = 'synthetic';
    const event = new SubmitEvent('submit');
    Object.defineProperty(event, 'target', { value: form });
    session.stepUp.mockRejectedValueOnce(new RequestFailure(403));
    await view.approve(event, draft.id);
    expect(view.review()).toBe(draft.id);
    const values = [...form.querySelectorAll<HTMLInputElement>('[name]')].map((input) => [input.name, input.value]);
    expect(Object.fromEntries(values)).toEqual({ reason: 'synthetic', password: '', code: '' });
    await view.approve(event, draft.id);
    expect(view.review()).toBeNull();
  });
});
