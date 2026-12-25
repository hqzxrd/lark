/**
 * Single-flight async action hook with synchronous re-entry blocking and unmount-safe state updates.
 * Prevents double-click races without duplicating `busyRef + useState + mountedRef + try/finally`.
 */

import { useCallback, useMemo, useRef, useState } from "react";
import { useIsMountedRef } from "./useIsMountedRef";

export interface AsyncAction {
  busy: boolean;
  isBusy: () => boolean;
  run: <T>(task: () => Promise<T>) => Promise<T | undefined>;
}

export function useAsyncAction(): AsyncAction {
  const [busy, setBusy] = useState(false);
  const busyRef = useRef(false);
  const mountedRef = useIsMountedRef();

  const isBusy = useCallback(() => busyRef.current, []);

  const run = useCallback(async <T>(task: () => Promise<T>): Promise<T | undefined> => {
    if (busyRef.current) return undefined;
    busyRef.current = true;
    setBusy(true);
    try {
      return await task();
    } finally {
      busyRef.current = false;
      if (mountedRef.current) {
        setBusy(false);
      }
    }
  }, []);

  return useMemo(() => ({ busy, isBusy, run }), [busy, isBusy, run]);
}
