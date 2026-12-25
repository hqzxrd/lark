/**
 * Refreshes running process enrichment for pinned apps on Dashboard when connection state or focus changes.
 */

import { useCallback, useEffect, useRef, useState } from "react";
import { larkApi } from "@/shared/api/tauri";
import type { ConnectionState, RunningProcessInfo } from "@/shared/api/types";
import { useDocumentVisibilitySync } from "@/shared/lib/useDocumentVisibilitySync";
import { useIsMountedRef } from "@/shared/lib/useIsMountedRef";

export function useDashboardProcesses(
  hasSavedApps: boolean,
  connectionState: ConnectionState,
  reportRunningProcesses: (processes: RunningProcessInfo[]) => void,
) {
  const [runningProcesses, setRunningProcesses] = useState<RunningProcessInfo[] | null>(null);
  const scanSeqRef = useRef(0);
  const mountedRef = useIsMountedRef();

  const refreshRunningProcesses = useCallback(() => {
    if (!hasSavedApps) return;
    const seq = ++scanSeqRef.current;
    void larkApi
      .listRunningApps()
      .then((list) => {
        if (!mountedRef.current || seq !== scanSeqRef.current) return;
        if (Array.isArray(list)) {
          setRunningProcesses(list);
          reportRunningProcesses(list);
        }
      })
      .catch(() => {
        // Non-critical process enrichment on dashboard.
      });
  }, [hasSavedApps, reportRunningProcesses]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: re-scan running processes when connectionState changes
  useEffect(() => {
    refreshRunningProcesses();
  }, [refreshRunningProcesses, connectionState]);

  useDocumentVisibilitySync(refreshRunningProcesses, hasSavedApps);

  return runningProcesses;
}
