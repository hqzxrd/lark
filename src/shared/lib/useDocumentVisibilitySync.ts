import { useEffect, useRef } from "react";

/**
 * Invokes `onActive` whenever the window regains focus or the document returns
 * to the visible state.
 */
export function useDocumentVisibilitySync(onActive: () => void, enabled = true): void {
  const callbackRef = useRef(onActive);

  useEffect(() => {
    callbackRef.current = onActive;
  }, [onActive]);

  useEffect(() => {
    if (!enabled) return;
    const handleFocus = () => callbackRef.current();
    const handleVisibilityChange = () => {
      if (document.visibilityState === "visible") {
        callbackRef.current();
      }
    };
    window.addEventListener("focus", handleFocus);
    document.addEventListener("visibilitychange", handleVisibilityChange);
    return () => {
      window.removeEventListener("focus", handleFocus);
      document.removeEventListener("visibilitychange", handleVisibilityChange);
    };
  }, [enabled]);
}
