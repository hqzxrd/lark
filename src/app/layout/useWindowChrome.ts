/**
 * Synchronizes frameless Tauri window focus/maximize state and exposes safe window control actions.
 */

import { getCurrentWindow } from "@tauri-apps/api/window";
import { useCallback, useEffect, useState } from "react";

export type ResizeEdgeDir = "North" | "NorthWest" | "NorthEast";

const RESIZE_SYNC_DEBOUNCE_MS = 80;

function runWindowCommand(action: () => Promise<void>): void {
  try {
    void action().catch(() => {
      // Ignore Tauri window errors outside desktop runtime or during shutdown.
    });
  } catch {
    // Ignore synchronous errors outside Tauri runtime.
  }
}

function bindWindowListeners(
  setWindowFocused: (focused: boolean) => void,
  setIsMaximized: (maximized: boolean) => void,
): () => void {
  let disposed = false;
  let resizeTimer: number | null = null;
  const unlisteners: Array<() => void> = [];

  const syncMaximized = () => {
    try {
      void getCurrentWindow()
        .isMaximized()
        .then((val) => {
          if (!disposed) setIsMaximized(val);
        })
        .catch(() => {
          // Ignore outside Tauri runtime.
        });
    } catch {
      // Ignore outside Tauri runtime.
    }
  };

  try {
    const win = getCurrentWindow();
    void win
      .isFocused()
      .then((val) => {
        if (!disposed) setWindowFocused(val);
      })
      .catch(() => {
        // Ignore outside Tauri runtime.
      });
    syncMaximized();

    void win
      .onFocusChanged(({ payload }) => {
        if (!disposed) setWindowFocused(payload);
      })
      .then((fn) => {
        if (disposed) fn();
        else unlisteners.push(fn);
      })
      .catch(() => {
        // Ignore outside Tauri runtime.
      });

    void win
      .onResized(() => {
        if (resizeTimer !== null) window.clearTimeout(resizeTimer);
        resizeTimer = window.setTimeout(() => {
          resizeTimer = null;
          syncMaximized();
        }, RESIZE_SYNC_DEBOUNCE_MS);
      })
      .then((fn) => {
        if (disposed) fn();
        else unlisteners.push(fn);
      })
      .catch(() => {
        // Ignore outside Tauri runtime.
      });
  } catch {
    // Browser preview fallback when Tauri window API is unavailable.
    const onFocus = () => setWindowFocused(true);
    const onBlur = () => setWindowFocused(false);
    window.addEventListener("focus", onFocus);
    window.addEventListener("blur", onBlur);
    unlisteners.push(() => {
      window.removeEventListener("focus", onFocus);
      window.removeEventListener("blur", onBlur);
    });
  }

  return () => {
    disposed = true;
    if (resizeTimer !== null) window.clearTimeout(resizeTimer);
    for (const fn of unlisteners) {
      fn();
    }
  };
}

export function useWindowChrome() {
  const [windowFocused, setWindowFocused] = useState(true);
  const [isMaximized, setIsMaximized] = useState(false);

  useEffect(() => bindWindowListeners(setWindowFocused, setIsMaximized), []);

  const minimize = useCallback(() => runWindowCommand(() => getCurrentWindow().minimize()), []);
  const toggleMaximize = useCallback(() => runWindowCommand(() => getCurrentWindow().toggleMaximize()), []);
  const close = useCallback(() => runWindowCommand(() => getCurrentWindow().close()), []);
  const startResizeEdge = useCallback(
    (dir: ResizeEdgeDir) => {
      if (isMaximized) return;
      runWindowCommand(() => getCurrentWindow().startResizeDragging(dir));
    },
    [isMaximized],
  );

  return {
    windowFocused,
    isMaximized,
    minimize,
    toggleMaximize,
    close,
    startResizeEdge,
  };
}
