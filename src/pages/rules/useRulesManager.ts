/**
 * Manages custom network routing rules with optimistic updates, per-rule busy locks, and RU Direct toggle.
 */

import { useCallback, useMemo, useState } from "react";
import { useConfig, useUi, useVpn } from "@/app/runtime";
import { larkApi } from "@/shared/api/tauri";
import type { NetworkRule, RuleAction } from "@/shared/api/types";
import { formatError } from "@/shared/i18n";
import { useAsyncAction } from "@/shared/lib/useAsyncAction";
import { useBusyKeys } from "@/shared/lib/useBusyKeys";

const RULES_SEARCH_MIN_COUNT = 5;

export function useRulesManager() {
  const { notify } = useUi();
  const { applyingChanges } = useVpn();
  const { settings, networkRules, updateSettings, setNetworkRulesOptimistic } = useConfig();
  const [query, setQuery] = useState("");
  const { busyKeys: busyIds, withBusyKey } = useBusyKeys();
  const { busy: ruDirectBusy, run: runRuDirect } = useAsyncAction();

  const filtered = useMemo(() => {
    if (networkRules.length <= RULES_SEARCH_MIN_COUNT) return networkRules;
    const q = query.trim().toLowerCase();
    if (!q) return networkRules;
    return networkRules.filter((r) => r.value.toLowerCase().includes(q) || r.comment?.toLowerCase().includes(q));
  }, [networkRules, query]);

  const withRuleBusy = useCallback(
    <T>(ruleId: string, fn: () => Promise<T>): Promise<T | null> =>
      withBusyKey(
        ruleId,
        async () => {
          try {
            return await fn();
          } catch (err) {
            notify(formatError(err), "error");
            return null;
          }
        },
        null,
      ),
    [notify, withBusyKey],
  );

  const updateRuleOptimistic = useCallback(
    async (ruleId: string, updater: (prev: NetworkRule) => NetworkRule): Promise<boolean> => {
      const result = await withRuleBusy(ruleId, async () => {
        const prevSnapshot = networkRules.find((r) => r.id === ruleId) ?? null;
        if (!prevSnapshot) return false;
        const updated = updater(prevSnapshot);
        setNetworkRulesOptimistic((prev) => prev.map((r) => (r.id === ruleId ? updated : r)));
        try {
          const saved = await larkApi.saveNetworkRule(updated);
          setNetworkRulesOptimistic((prev) => prev.map((r) => (r.id === ruleId ? saved : r)));
          return true;
        } catch (err) {
          setNetworkRulesOptimistic((prev) => prev.map((r) => (r.id === ruleId ? prevSnapshot : r)));
          throw err;
        }
      });
      return result === true;
    },
    [networkRules, setNetworkRulesOptimistic, withRuleBusy],
  );

  const handleAdd = useCallback(
    async (rule: NetworkRule): Promise<boolean> => {
      const normValue = rule.value.trim().toLowerCase();
      const existing =
        networkRules.find((r) => r.matchType === rule.matchType && r.value.trim().toLowerCase() === normValue) ?? null;

      if (existing) {
        return updateRuleOptimistic(existing.id, (prev) => ({
          ...prev,
          value: rule.value,
          action: rule.action,
          enabled: true,
        }));
      }

      try {
        const saved = await larkApi.saveNetworkRule(rule);
        setNetworkRulesOptimistic((prev) =>
          prev.some((r) => r.id === saved.id) ? prev.map((r) => (r.id === saved.id ? saved : r)) : [...prev, saved],
        );
        return true;
      } catch (err) {
        notify(formatError(err), "error");
        return false;
      }
    },
    [networkRules, notify, setNetworkRulesOptimistic, updateRuleOptimistic],
  );

  const handleToggle = useCallback(
    (rule: NetworkRule, enabled: boolean) => {
      void updateRuleOptimistic(rule.id, (prev) => ({ ...prev, enabled }));
    },
    [updateRuleOptimistic],
  );

  const handleCycleAction = useCallback(
    (rule: NetworkRule, action: RuleAction) => {
      void updateRuleOptimistic(rule.id, (prev) => ({ ...prev, action }));
    },
    [updateRuleOptimistic],
  );

  const handleDelete = useCallback(
    (ruleId: string) => {
      void withRuleBusy(ruleId, async () => {
        const prevIdx = networkRules.findIndex((r) => r.id === ruleId);
        const prevSnapshot = prevIdx >= 0 ? networkRules[prevIdx] : null;
        setNetworkRulesOptimistic((prev) => prev.filter((r) => r.id !== ruleId));
        try {
          await larkApi.deleteNetworkRule(ruleId);
        } catch (err) {
          if (prevSnapshot) {
            setNetworkRulesOptimistic((prev) => {
              if (prev.some((r) => r.id === ruleId)) return prev;
              const next = [...prev];
              const insertAt = Math.min(Math.max(0, prevIdx), next.length);
              next.splice(insertAt, 0, prevSnapshot);
              return next;
            });
          }
          throw err;
        }
      });
    },
    [networkRules, setNetworkRulesOptimistic, withRuleBusy],
  );

  const handleToggleRuDirect = useCallback(
    (ruDirect: boolean) => runRuDirect(() => updateSettings({ ruDirect })),
    [runRuDirect, updateSettings],
  );

  return {
    settings,
    networkRules,
    filtered,
    applyingChanges,
    query,
    setQuery,
    busyIds,
    ruDirectBusy,
    handleAdd,
    handleToggle,
    handleCycleAction,
    handleDelete,
    handleToggleRuDirect,
  };
}
