import { ChangeDetectionStrategy, Component, input, output } from '@angular/core';
import { LucideDynamicIcon, type LucideIconData } from '@lucide/angular';
import { BrnToggleGroup, BrnToggleGroupItem, type ToggleValue } from '@spartan-ng/brain/toggle-group';

export interface IbSegmentedOption<T extends string = string> {
  value: T;
  label: string;
  icon?: LucideIconData;
}

@Component({
  selector: 'ib-segmented-control',
  standalone: true,
  imports: [BrnToggleGroup, BrnToggleGroupItem, LucideDynamicIcon],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './ib-segmented-control.component.html',
})
export class IbSegmentedControlComponent<T extends string = string> {
  readonly options = input.required<readonly IbSegmentedOption<T>[]>();
  readonly value = input.required<T>();
  readonly ariaLabel = input('');
  readonly valueChange = output<T>();

  onValueChange(next: ToggleValue<T>): void {
    if (typeof next === 'string' && next !== this.value()) {
      this.valueChange.emit(next as T);
    }
  }
}
