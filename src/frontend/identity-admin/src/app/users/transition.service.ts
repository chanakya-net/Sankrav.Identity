import { DestroyRef, Injectable, inject } from '@angular/core';
import { AdminApi, RequestFailure, type Receipt, type Transition } from '../core/contracts';
import { Session } from '../core/session';
import { accountIntent } from '../core/command-intent';
import { DirectoryService } from './directory.service';

@Injectable()
export class Transitions {
  private readonly api = inject(AdminApi);
  private readonly session = inject(Session);
  private readonly directory = inject(DirectoryService);
  private readonly store = this.directory.store;
  private readonly destroy = inject(DestroyRef);

  async resolve(cmd: Transition, check: boolean, proof?: { password: string; code: string }) {
    if (this.store.saving() || (!check && this.store.uncertain())) return;
    this.store.update({ saving: true, notice: '' });
    try {
      const receipt = await this.request(cmd, check, proof);
      if (this.destroy.destroyed) return;
      this.verify(receipt, cmd);
      const delivery = {
        pending: 'Product notifications pending.',
        acknowledged: 'Products acknowledged receipt.',
        none: '',
      }[receipt.delivery];
      this.store.update({
        uncertain: null,
        notice: receipt.account.name + ' is ' + receipt.account.state + '. ' + delivery,
      });
      this.directory.reload();
    } catch (e) {
      if (this.destroy.destroyed) return;
      if (e instanceof RequestFailure && e.status === 401) {
        this.session.expire();
        return;
      }
      if (!check && e instanceof RequestFailure && [400, 403, 409, 422, 429].includes(e.status)) {
        this.store.update({ notice: this.failure(e.status) });
        this.directory.reload();
      } else {
        this.store.update({
          uncertain: cmd,
          notice: 'The outcome is unknown. Check this operation before making another change.',
        });
      }
    } finally {
      if (!this.destroy.destroyed) this.store.update({ saving: false });
    }
  }
  private async request(cmd: Transition, check: boolean, proof?: { password: string; code: string }) {
    if (check) return this.api.receipt(cmd.operationId);
    if (proof) {
      await this.session.stepUp(
        proof.password,
        proof.code,
        'users.' + cmd.action,
        cmd.operationId,
        await accountIntent(cmd),
      );
    }
    return this.api.transition(cmd);
  }
  private failure(status: number) {
    if (status === 403) return 'Access denied. Sign in with a fresh code and check that this action is enabled.';
    if (status === 409) return 'The change was not applied. Check the account status and verified sign-in methods.';
    return 'Change rejected. Review the account and reason before trying again.';
  }
  private verify(receipt: Receipt, cmd: Transition) {
    if (
      receipt?.operationId !== cmd.operationId ||
      receipt.account?.id !== cmd.id ||
      !(receipt.account.revision > cmd.revision) ||
      !['none', 'pending', 'acknowledged'].includes(receipt.delivery)
    )
      throw new Error('Unverified outcome');
    const state = receipt.account.state;
    if (
      (cmd.action === 'disable' && state !== 'disabled') ||
      (cmd.action === 'close' && state !== 'closed') ||
      (cmd.action === 'enable' && !['active', 'pending', 'locked'].includes(state))
    )
      throw new Error('Unexpected state');
  }
}
