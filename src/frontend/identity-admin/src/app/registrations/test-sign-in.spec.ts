import { describe, it, expect, vi } from 'vitest';
import { type ComponentFixture, TestBed } from '@angular/core/testing';
import { TranslocoTestingModule } from '@jsverse/transloco';
import { AdminApi, RequestFailure } from '../core/contracts';
import { Session } from '../core/session';
import { DraftsStore } from './drafts.store';
import { publishing } from './publishing.english';
import { TestSignIn } from './test-sign-in';
import type { Setup, TestProgress } from './publishing';

const link = 'https://accounts.test/Account/ApplicationTest?ticket=once';
const waiting: TestProgress = {
  open: true,
  opened: false,
  signedIn: false,
  reported: false,
  linked: false,
  closed: false,
  delivered: false,
  passed: null,
  failure: null,
  createdAt: '2026-12-22T00:00:00Z',
  expiresAt: '2026-12-22T00:30:00Z',
};
function application(test: TestProgress | null) {
  return {
    id: 'setup',
    baseRevision: 0,
    current: { held: false, disabled: false, revision: 1 },
    review: { decision: { id: 'submission', state: 'applying' }, operations: [], test },
  } as unknown as Setup;
}
async function setup(test: TestProgress | null) {
  const api = { request: vi.fn() };
  const session = { can: () => true, expire: vi.fn() };
  const drafts = { load: vi.fn(), busy: () => false, pending: () => null };
  TestBed.configureTestingModule({
    imports: [
      TestSignIn,
      TranslocoTestingModule.forRoot({
        langs: { en: { publishing } },
        translocoConfig: { availableLangs: ['en'], defaultLang: 'en' },
      }),
    ],
    providers: [
      { provide: AdminApi, useValue: api },
      { provide: Session, useValue: session },
      { provide: DraftsStore, useValue: drafts },
    ],
  });
  const view = TestBed.createComponent(TestSignIn);
  await show(view, test);
  return { view, api, session, drafts };
}
async function show(view: ComponentFixture<TestSignIn>, test: TestProgress | null) {
  view.componentRef.setInput('setup', application(test));
  await view.whenStable();
}
async function press(view: ComponentFixture<TestSignIn>) {
  view.nativeElement.querySelector('button').click();
  await view.whenStable();
}

describe('Test sign-in', () => {
  it('prepares a one-time link and hides it once the temporary account exists', async () => {
    const { view, api, drafts } = await setup(null);
    api.request.mockResolvedValueOnce({ url: link });
    await press(view);
    expect(api.request).toHaveBeenCalledWith('registration-drafts/submission/test-sign-in', {});
    expect(drafts.load).toHaveBeenCalledWith('setup', true);
    await show(view, waiting);
    expect(view.nativeElement.querySelector('a').href).toBe(link);
    await show(view, { ...waiting, opened: true });
    expect(view.nativeElement.querySelector('a')).toBeNull();
    expect(view.nativeElement.querySelectorAll('.reached')).toHaveLength(1);
    expect(view.nativeElement.querySelector('button').textContent).toContain('Test again');
    await show(view, { ...waiting, opened: true, closed: true });
    expect(view.nativeElement.querySelector('button')).toBeNull();
  });

  it('reports a failed request and ends an expired session', async () => {
    const { view, api, session } = await setup(null);
    api.request.mockRejectedValueOnce(new RequestFailure(409));
    await press(view);
    expect(view.nativeElement.querySelector('[role=alert]')).not.toBeNull();
    expect(session.expire).not.toHaveBeenCalled();
    api.request.mockRejectedValueOnce(new RequestFailure(401));
    await press(view);
    expect(session.expire).toHaveBeenCalled();
  });

  it('offers nothing more after the test passed', async () => {
    const { view } = await setup({ ...waiting, open: false, passed: true });
    expect(view.nativeElement.querySelector('button')).toBeNull();
    expect(view.nativeElement.querySelector('[role=status]')).not.toBeNull();
  });
});
