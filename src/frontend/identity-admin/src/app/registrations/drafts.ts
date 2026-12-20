import { ChangeDetectionStrategy, Component, inject, signal, type OnInit } from '@angular/core';
import { IbButtonDirective } from '@identity/ui';
import { Session } from '../core/session';
import { DraftsStore, type Registration } from './drafts.store';

@Component({
  selector: 'identity-registration-drafts',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [IbButtonDirective],
  providers: [DraftsStore],
  templateUrl: './drafts.html',
})
export class RegistrationDrafts implements OnInit {
  readonly store = inject(DraftsStore);
  readonly session = inject(Session);
  readonly showProposal = signal(false);
  readonly review = signal<string | null>(null);

  ngOnInit() {
    void this.store.load();
  }

  propose(event: SubmitEvent) {
    event.preventDefault();
    const form = event.target as HTMLFormElement;
    const data = new FormData(form);
    const value = (name: string) => String(data.get(name) ?? '').trim();
    const lines = (name: string) =>
      value(name)
        .split('\n')
        .map((item) => item.trim())
        .filter(Boolean);
    const registration: Registration = {
      ApplicationId: value('applicationId'),
      ClientId: value('clientId'),
      Product: value('product'),
      Platform: 'web',
      Environment: value('environment'),
      ClientType: 'confidential',
      DisplayName: value('displayName'),
      RedirectUris: lines('redirects'),
      LogoutUris: lines('logouts'),
      BackchannelLogoutUri: value('backchannel'),
      EventEndpointUri: value('events'),
      Scopes: lines('scopes'),
      KeyReferences: lines('references'),
      Owner: value('owner'),
      Disabled: true,
      UpdatedBy: '',
      SharedDeviceDefault: data.has('sharedDevice'),
    };
    void this.store.propose(registration, Number(value('baseRevision')), value('reason'));
  }

  approve(event: SubmitEvent, id: string) {
    event.preventDefault();
    const form = event.target as HTMLFormElement;
    const data = new FormData(form);
    const reason = String(data.get('reason') ?? '');
    const password = String(data.get('password') ?? '');
    const code = String(data.get('code') ?? '');
    form.reset();
    this.review.set(null);
    void this.store.approve(id, reason, password, code);
  }
}
