/**
 * Tracks whether the owning component is currently mounted to guard async state updates.
 */

import { type RefObject, useEffect, useRef } from "react";

export function useIsMountedRef(): RefObject<boolean> {
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  return mountedRef;
}
