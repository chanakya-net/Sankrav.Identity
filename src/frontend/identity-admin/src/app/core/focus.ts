import { afterNextRender, inject, Injector, type ElementRef } from '@angular/core';

/** Moves keyboard focus once the next render has added or restored the target. */
export function focusAfterRender() {
  const injector = inject(Injector);
  return (target: () => ElementRef<HTMLElement> | undefined) => {
    afterNextRender(() => target()?.nativeElement.focus(), { injector });
  };
}
