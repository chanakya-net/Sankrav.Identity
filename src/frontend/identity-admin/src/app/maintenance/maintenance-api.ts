export interface Field {
  name: string;
  label: string;
  type: 'text' | 'password' | 'select' | 'json';
  help: string;
  options: string[];
  optional: boolean;
}

export interface Task {
  id: string;
  label: string;
  group: string;
  description: string;
  confirm: boolean;
  fields: Field[];
}

export interface Inventory {
  project: string;
  operations: Task[];
}

export interface Outcome {
  message: string;
  download?: string;
  fileName?: string;
}

export class MaintenanceFailure extends Error {
  constructor(
    readonly code: string,
    readonly detail = '',
  ) {
    super('Maintenance request failed');
  }
}

function validField(field: Field) {
  return (
    typeof field.name === 'string' &&
    !!field.name &&
    typeof field.label === 'string' &&
    ['text', 'password', 'select', 'json'].includes(field.type) &&
    typeof field.optional === 'boolean' &&
    (field.type !== 'select' || (Array.isArray(field.options) && field.options.every((v) => typeof v === 'string')))
  );
}

function validTask(task: Task) {
  return (
    typeof task.id === 'string' &&
    !!task.id &&
    !['inventory', 'exit'].includes(task.id) &&
    typeof task.label === 'string' &&
    typeof task.group === 'string' &&
    typeof task.description === 'string' &&
    typeof task.confirm === 'boolean' &&
    Array.isArray(task.fields) &&
    task.fields.every(validField) &&
    new Set(task.fields.map((f) => f.name)).size === task.fields.length
  );
}

const key = /^[A-Za-z0-9_-]{43}$/;

export class MaintenanceApi {
  #token: string;
  constructor(launch: string) {
    this.#token = launch;
  }

  async open(): Promise<Inventory> {
    const data = await this.post<Inventory & { session: string }>({ action: 'inventory' });
    if (
      !key.test(data.session) ||
      data.session === this.#token ||
      typeof data.project !== 'string' ||
      !Array.isArray(data.operations) ||
      !data.operations.every(validTask) ||
      new Set(data.operations.map((t) => t.id)).size !== data.operations.length
    ) {
      this.clear();
      throw new MaintenanceFailure('unavailable');
    }
    this.#token = data.session;
    return { project: data.project, operations: data.operations };
  }

  run(action: string, fields: Record<string, string>, operationId: string, confirmed: boolean) {
    return this.post<Outcome>({ action, fields, operationId, confirmed });
  }

  async exit() {
    try {
      await this.post({ action: 'exit' });
    } finally {
      this.clear();
    }
  }

  clear() {
    this.#token = '';
  }

  private async post<T>(body: { action: string; [key: string]: unknown }): Promise<T> {
    if (!key.test(this.#token)) throw new MaintenanceFailure('expired');
    const short = body.action === 'inventory' || body.action === 'exit';
    const response = await fetch('/maintenance', {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + this.#token, 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      cache: 'no-store',
      credentials: 'omit',
      referrerPolicy: 'no-referrer',
      redirect: 'error',
      signal: AbortSignal.timeout(short ? 12000 : 910000),
    });
    if (response.status === 401 || response.status === 403) {
      this.clear();
      throw new MaintenanceFailure('expired');
    }
    if (response.ok && body.action === 'exit') return undefined as T;
    const data = await response.json().catch(() => null);
    if (!response.ok || !data) {
      const message = typeof data?.message === 'string' ? data.message : '';
      const errors: Record<number, string> = { 400: 'input', 409: 'conflict', 503: 'unavailable' };
      const code = errors[response.status];
      throw new MaintenanceFailure(code || 'unavailable', code ? message : '');
    }
    return data as T;
  }
}
