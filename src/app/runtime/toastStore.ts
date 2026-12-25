/**
 * Plain-TS toast notification queue backed by `ObservableStore`.
 * Tracks active dismissal timers so `dispose()` leaves no pending callbacks.
 */

import { ObservableStore, type StoreListener } from "./store";

export type ToastTone = "info" | "ok" | "error";

export interface ToastItem {
  id: number;
  message: string;
  tone: ToastTone;
}

const TOAST_AUTO_DISMISS_MS = 3_600;
const MAX_PREVIOUS_TOASTS = 2;

export class ToastStore {
  private readonly store = new ObservableStore<ToastItem[]>([]);
  private readonly timers = new Set<ReturnType<typeof setTimeout>>();
  private nextId = 0;
  private disposed = false;

  readonly getSnapshot = (): ToastItem[] => this.store.getSnapshot();

  readonly subscribe = (listener: StoreListener): (() => void) => this.store.subscribe(listener);

  readonly notify = (message: string, tone: ToastTone = "info"): void => {
    if (this.disposed) return;
    const id = ++this.nextId;
    this.store.update((prev) => [...prev.slice(-MAX_PREVIOUS_TOASTS), { id, message, tone }]);
    const timer = globalThis.setTimeout(() => {
      this.timers.delete(timer);
      if (this.disposed) return;
      this.store.update((prev) => prev.filter((item) => item.id !== id));
    }, TOAST_AUTO_DISMISS_MS);
    this.timers.add(timer);
  };

  clearTimers(): void {
    for (const timer of this.timers) {
      globalThis.clearTimeout(timer);
    }
    this.timers.clear();
  }

  clear(): void {
    this.clearTimers();
    if (this.store.getSnapshot().length > 0) {
      this.store.set([]);
    }
  }

  dispose(): void {
    this.disposed = true;
    this.clearTimers();
  }
}
