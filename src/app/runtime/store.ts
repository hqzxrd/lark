/**
 * Minimal synchronous observable store compatible with React 19 `useSyncExternalStore`.
 * Each domain controller owns one or more stores privately and exposes read-only snapshots.
 */

export type StoreListener = () => void;

export class ObservableStore<T> {
  private snapshot: T;
  private listeners = new Set<StoreListener>();

  constructor(initial: T) {
    this.snapshot = initial;
  }

  readonly getSnapshot = (): T => this.snapshot;

  readonly subscribe = (listener: StoreListener): (() => void) => {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  };

  set(next: T): void {
    if (Object.is(this.snapshot, next)) return;
    this.snapshot = next;
    for (const listener of this.listeners) {
      listener();
    }
  }

  update(updater: (prev: T) => T): void {
    this.set(updater(this.snapshot));
  }
}
