/**
 * Orchestrates the Apps page by combining running process discovery, rule actions, and filtering.
 */

import { useMemo, useState } from "react";
import { useAppRulesGetter, useConfig, useUi, useVpn } from "@/app/runtime";
import { isVpnActiveState } from "@/shared/lib/format";
import { type FilterMode, filterMergedApps, mergeProcessesAndRules } from "./process-scoring";
import { useAppRuleActions } from "./useAppRuleActions";
import { useRunningProcesses } from "./useRunningProcesses";

export function useAppsManager() {
  const { notify } = useUi();
  const { status, applyingChanges, refreshStatus } = useVpn();
  const {
    appRules,
    busyAppKeys,
    restartHintKeys,
    saveAppRuleOptimistic,
    deleteAppRuleOptimistic,
    setAppRulesOptimistic,
    reportRunningProcesses,
    refreshAppRules,
  } = useConfig();

  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<FilterMode>("all");

  const processes = useRunningProcesses({
    appRules,
    reportRunningProcesses,
    notify,
  });

  const getAppRules = useAppRulesGetter();
  const actions = useAppRuleActions({
    getAppRules,
    saveAppRuleOptimistic,
    deleteAppRuleOptimistic,
    setAppRulesOptimistic,
    refreshAppRules,
    refreshStatus,
    notify,
  });

  const isVpnActive = isVpnActiveState(status.state);

  const entries = useMemo(
    () =>
      mergeProcessesAndRules({
        running: processes.running,
        appRules,
        isVpnActive,
        restartHintKeys,
      }),
    [appRules, isVpnActive, processes.running, restartHintKeys],
  );

  const filtered = useMemo(() => filterMergedApps(entries, filter, query), [entries, filter, query]);

  const activeCount = useMemo(() => entries.filter((e) => e.enabled).length, [entries]);

  return {
    entries,
    filtered,
    activeCount,
    folderScopesByRuleId: processes.folderScopesByRuleId,
    refreshing: processes.refreshing,
    query,
    setQuery,
    filter,
    setFilter,
    busyAppKeys,
    applyingChanges,
    loadRunning: processes.loadRunning,
    ...actions,
    notify,
  };
}
