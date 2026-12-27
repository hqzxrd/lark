/**
 * Manages UDP diagnostics execution, log fetching, and clipboard copy on Settings Diagnostics tab.
 * Uses `useAsyncAction` for single-flight, unmount-safe async requests.
 */

import { useCallback, useState } from "react";
import { useUi } from "@/app/runtime";
import { larkApi } from "@/shared/api/tauri";
import type { UdpDiagnosticsReport } from "@/shared/api/types";
import { formatError, UI_MESSAGES } from "@/shared/i18n";
import { copyToClipboard } from "@/shared/lib/format";
import { useAsyncAction } from "@/shared/lib/useAsyncAction";
import { useIsMountedRef } from "@/shared/lib/useIsMountedRef";

export function useSettingsDiagnostics() {
  const { notify } = useUi();

  const [diagnosticsReport, setDiagnosticsReport] = useState<UdpDiagnosticsReport | null>(null);
  const [logs, setLogs] = useState<string[]>([]);

  const mountedRef = useIsMountedRef();
  const { busy: logsLoading, run: runLoadLogs } = useAsyncAction();
  const { busy: diagnosticsRunning, run: runDiagnostics } = useAsyncAction();

  const loadLogs = useCallback(
    () =>
      runLoadLogs(async () => {
        try {
          const lines = await larkApi.getLogs();
          if (mountedRef.current) setLogs(lines);
        } catch (err) {
          notify(formatError(err), "error");
        }
      }),
    [notify, runLoadLogs],
  );

  const handleRunDiagnostics = useCallback(
    () =>
      runDiagnostics(async () => {
        try {
          const report = await larkApi.runUdpDiagnostics();
          if (mountedRef.current) setDiagnosticsReport(report);
        } catch (err) {
          notify(formatError(err), "error");
        }
      }),
    [notify, runDiagnostics],
  );

  const handleCopyLogs = useCallback(async () => {
    if (logs.length === 0) return;
    const ok = await copyToClipboard(logs.join("\n"));
    notify(ok ? UI_MESSAGES.logsCopied : UI_MESSAGES.logsCopyFailed, ok ? "ok" : "error");
  }, [logs, notify]);

  return {
    diagnosticsRunning,
    diagnosticsReport,
    logs,
    logsLoading,
    loadLogs,
    handleRunDiagnostics,
    handleCopyLogs,
  };
}

export type SettingsDiagnosticsState = ReturnType<typeof useSettingsDiagnostics>;
