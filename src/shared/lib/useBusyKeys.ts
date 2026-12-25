/**
 * Tracks per-key synchronous and reactive busy locks for concurrent list item actions.
 */

import { useCallback, useRef, useState } from "react";

export function useBusyKeys() {
  const [busyKeys, setBusyKeys] = useState<Set<string>>(() => new Set());
  const busyKeysRef = useRef<Set<string>>(new Set());

  const acquire = useCallback((key: string): boolean => {
    if (busyKeysRef.current.has(key)) return false;
    busyKeysRef.current.add(key);
    setBusyKeys((prev) => new Set(prev).add(key));
    return true;
  }, []);

  const release = useCallback((key: string) => {
    if (!busyKeysRef.current.delete(key)) return;
    setBusyKeys((prev) => {
      const next = new Set(prev);
      next.delete(key);
      return next;
    });
  }, []);

  const withBusyKey = useCallback(
    async <T>(key: string, task: () => Promise<T>, onBusy: T): Promise<T> => {
      if (!acquire(key)) return onBusy;
      try {
        return await task();
      } finally {
        release(key);
      }
    },
    [acquire, release],
  );

  return { busyKeys, busyKeysRef, acquire, release, withBusyKey };
}
