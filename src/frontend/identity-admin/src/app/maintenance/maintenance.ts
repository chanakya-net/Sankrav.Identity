import { ChangeDetectionStrategy, Component, computed, inject } from '@angular/core';
import { TranslocoDirective, TranslocoPipe } from '@jsverse/transloco';
import { IbThemeToggleComponent, IbButtonDirective } from '@identity/ui';
import { type Task } from './maintenance-api';
import { MaintenanceStore } from './maintenance.store';

export { MaintenanceApi } from './maintenance-api';

@Component({
  selector: 'identity-admin',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [TranslocoDirective, TranslocoPipe, IbThemeToggleComponent, IbButtonDirective],
  providers: [MaintenanceStore],
  templateUrl: './maintenance.html',
  styleUrl: './maintenance.css',
  host: { '(window:pagehide)': 'store.forget()' },
})
export class Maintenance {
  readonly store = inject(MaintenanceStore);
  readonly groups = computed(() => {
    const groups = new Map<string, Task[]>();
    for (const task of this.store.inventory()?.operations ?? []) {
      const list = groups.get(task.group) ?? [];
      list.push(task);
      groups.set(task.group, list);
    }
    return [...groups];
  });
  constructor() {
    void this.store.open();
  }
  select(id: string) {
    const task = this.store.inventory()?.operations.find((item) => item.id === id);
    if (task) this.choose(task);
  }
  choose(task: Task) {
    this.store.choose(task);
    requestAnimationFrame(() => document.getElementById('task')?.focus());
  }
  async submit(event: Event, task: Task, form: HTMLFormElement, confirmed: boolean) {
    event.preventDefault();
    const data = new FormData(form);
    HTMLFormElement.prototype.reset.call(form);
    await this.store.run(task, data, confirmed);
    requestAnimationFrame(() => document.getElementById('outcome')?.focus());
  }
  download() {
    const result = this.store.result();
    if (!result?.download) return;
    const link = document.createElement('a');
    const url = URL.createObjectURL(new Blob([result.download], { type: 'application/json' }));
    link.download = /^[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,120}\.json$/.test(result.fileName ?? '')
      ? (result.fileName ?? 'summary.json')
      : 'summary.json';
    link.href = url;
    link.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
}
