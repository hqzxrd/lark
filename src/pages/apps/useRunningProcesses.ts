/**
 * Fetches running processes and optional folder-scope metadata for exact-path rules.
 * Guards responses with sequence counters and mount checks to discard stale scans.
 */

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { larkApi } from "@/shared/api/tauri";
import type { AppFolderScopeInfo, AppRule, RunningProcessInfo } from "@/shared/api/types";
import { formatError } from "@/shared/i18n";
import { useDocumentVisibilitySync } from "@/shared/lib/useDocumentVisibilitySync";
import { useIsMountedRef } from "@/shared/lib/useIsMountedRef";

interface UseRunningProcessesInput {
  appRules: AppRule[];
  reportRunningProcesses: (processes: RunningProcessInfo[]) => void;
  notify: (message: string, tone?: "info" | "ok" | "error") => void;
}

export function useRunningProcesses({ appRules, reportRunningProcesses, notify }: UseRunningProcessesInput) {
  const [running, setRunning] = useState<RunningProcessInfo[]>([]);
  const [folderScopesByRuleId, setFolderScopesByRuleId] = useState<Record<string, AppFolderScopeInfo>>({});
  const [refreshing, setRefreshing] = useState(false);

  const mountedRef = useIsMountedRef();
  const loadSeqRef = useRef(0);
  const scopeSeqRef = useRef(0);

  const loadRunning = useCallback(
    async (silent = false) => {
      const reqId = ++loadSeqRef.current;
      if (!silent) {
        setRefreshing(true);
      }
      try {
        const list = await larkApi.listRunningApps();
        if (!mountedRef.current || reqId !== loadSeqRef.current) return;
        const arr = Array.isArray(list) ? list : [];
        setRunning(arr);
        reportRunningProcesses(arr);
      } catch (err) {
        if (!mountedRef.current || reqId !== loadSeqRef.current) return;
        if (!silent) {
          notify(formatError(err), "error");
        }
      } finally {
        if (!silent && mountedRef.current && reqId === loadSeqRef.current) {
          setRefreshing(false);
        }
      }
    },
    [notify, reportRunningProcesses],
  );

  useEffect(() => {
    void loadRunning();
  }, [loadRunning]);

  const exactRulesFingerprint = useMemo(
    () =>
      appRules
        .filter((r) => r.target.kind === "exactPath")
        .map((r) => `${r.id}:${r.target.kind === "exactPath" ? r.target.path : ""}`)
        .join("|"),
    [appRules],
  );

  useEffect(() => {
    const reqId = ++scopeSeqRef.current;
    if (!exactRulesFingerprint) {
      setFolderScopesByRuleId({});
      return;
    }
    void larkApi
      .inspectAppFolderScopes()
      .then((list) => {
        if (!mountedRef.current || reqId !== scopeSeqRef.current) return;
        const map: Record<string, AppFolderScopeInfo> = {};
        for (const item of Array.isArray(list) ? list : []) {
          if (item?.appId) {
            map[item.appId] = item;
          }
        }
        setFolderScopesByRuleId(map);
      })
      .catch(() => {
        // Optional folder scope enrichment.
      });
  }, [exactRulesFingerprint]);

  const handleWindowActive = useCallback(() => {
    void loadRunning(true);
  }, [loadRunning]);

  useDocumentVisibilitySync(handleWindowActive);

  return {
    running,
    folderScopesByRuleId,
    refreshing,
    loadRunning,
  };
}
