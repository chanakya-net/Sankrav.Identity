import { DestroyRef, Injectable, inject, resource, signal } from '@angular/core';
import type { Operator } from './contracts';
import { AdminApi, RequestFailure } from './contracts';

@Injectable({ providedIn: 'root' })
export class Session {
  private readonly api = inject(AdminApi);
  private readonly destroy = inject(DestroyRef);
  private readonly channel = new BroadcastChannel('identity-operators');
  private epoch = 0;
  readonly current = signal<Operator | null>(null);
  readonly busy = signal(false);
  readonly error = signal('');
  readonly retryLogout = signal(false);
  readonly ready = signal(false);
  readonly enrollment = resource({
    params: () => (this.ready() && !this.current() ? true : undefined),
    loader: async () => {
      try {
        const result = await this.api.request<{ enabled: boolean }>('enrollment');
        return result.enabled === true;
      } catch {
        return false;
      }
    },
  });
  constructor() {
    this.channel.onmessage = () => this.expire();
    const timer = window.setInterval(() => {
      if (this.current() && !this.busy()) void this.restore();
    }, 30000);
    this.destroy.onDestroy(() => {
      window.clearInterval(timer);
      this.channel.close();
    });
  }
  can(grant: string) {
    return this.current()?.grants.includes(grant) === true;
  }
  expire() {
    this.epoch++;
    this.current.set(null);
    this.busy.set(false);
    this.ready.set(true);
    this.error.set('Your session changed. Sign in again.');
  }
  async restore() {
    const epoch = ++this.epoch;
    try {
      const operator = await this.api.session();
      if (epoch !== this.epoch) return;
      const previous = this.current();
      if (
        previous &&
        (operator.name !== previous.name ||
          operator.version !== previous.version ||
          operator.sessionId !== previous.sessionId ||
          JSON.stringify(operator.grants) !== JSON.stringify(previous.grants))
      ) {
        this.expire();
        return;
      }
      if (!previous) this.current.set(operator);
      this.error.set('');
    } catch (e) {
      if (epoch !== this.epoch) return;
      this.current.set(null);
      this.error.set(
        e instanceof RequestFailure && e.status === 401 ? '' : 'Session verification is unavailable. Retry sign-in.',
      );
    } finally {
      this.ready.set(true);
    }
  }
  async login(name: string, password: string, code: string) {
    if (this.busy() || this.retryLogout()) return;
    const epoch = ++this.epoch;
    this.busy.set(true);
    this.error.set('');
    try {
      const operator = await this.api.login(name, password, code);
      if (epoch !== this.epoch) return;
      this.channel.postMessage('changed');
      this.current.set(operator);
    } catch (e) {
      if (epoch !== this.epoch) return;
      this.error.set(
        e instanceof RequestFailure && [401, 403].includes(e.status)
          ? 'Sign-in failed. Check your credentials and code.'
          : 'Sign-in unavailable. Try again.',
      );
    } finally {
      if (epoch === this.epoch) this.busy.set(false);
    }
  }
  async stepUp(password: string, code: string, grant: string, operationId: string, intent: string) {
    const previous = this.current();
    if (this.busy() || !previous) throw new RequestFailure(403);
    const epoch = ++this.epoch;
    this.busy.set(true);
    try {
      const operator = await this.api.stepUp(password, code, grant, operationId, intent);
      if (epoch !== this.epoch || operator.id !== previous.id || operator.version !== previous.version) {
        this.expire();
        throw new RequestFailure(401);
      }
      this.current.set(operator);
      this.channel.postMessage('changed');
      return operator;
    } finally {
      if (epoch === this.epoch) this.busy.set(false);
    }
  }

  async logout() {
    if (this.busy()) return;
    ++this.epoch;
    this.current.set(null);
    this.busy.set(true);
    this.error.set('');
    this.channel.postMessage('signed-out');
    try {
      await this.api.logout();
      this.retryLogout.set(false);
    } catch {
      this.retryLogout.set(true);
      this.error.set('Sign-out could not be confirmed. Retry to end this session.');
    } finally {
      this.busy.set(false);
    }
  }
}
