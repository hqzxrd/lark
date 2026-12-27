/**
 * Action callbacks for creating, toggling, scoping, and removing per-app routing rules.
 * Reads live rules via `getAppRules()` so async handlers avoid stale closures and render-body refs.
 */

import { useCallback, useRef } from "react";
import type { MergedAppEntry } from "@/entities/app-process/AppRow";
import { larkApi } from "@/shared/api/tauri";
import type { AppRule } from "@/shared/api/types";
import { formatError, UI_MESSAGES } from "@/shared/i18n";

function generateRuleId(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  return `app-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
}

interface UseAppRuleActionsInput {
  getAppRules: () => AppRule[];
  saveAppRuleOptimistic: (busyKey: string, rule: AppRule) => Promise<boolean>;
  deleteAppRuleOptimistic: (busyKey: string, ruleId: string) => Promise<void>;
  setAppRulesOptimistic: (updater: (prev: AppRule[]) => AppRule[]) => void;
  refreshAppRules: () => Promise<void>;
  refreshStatus: () => Promise<void>;
  notify: (message: string, tone?: "info" | "ok" | "error") => void;
}

export function useAppRuleActions({
  getAppRules,
  saveAppRuleOptimistic,
  deleteAppRuleOptimistic,
  setAppRulesOptimistic,
  refreshAppRules,
  refreshStatus,
  notify,
}: UseAppRuleActionsInput) {
  const expandingKeysRef = useRef<Set<string>>(new Set());

  const upsertRule = useCallback(
    async (entry: MergedAppEntry, patch: Partial<AppRule>): Promise<boolean> => {
      const existing = entry.ruleId ? (getAppRules().find((r) => r.id === entry.ruleId) ?? null) : null;
      const rule: AppRule = existing
        ? { ...existing, ...patch }
        : {
            id: generateRuleId(),
            displayName: entry.displayName,
            target: entry.target,
            enabled: entry.enabled,
            killSwitch: entry.killSwitch,
            killSwitchPersistent: entry.killSwitchPersistent,
            tcpOnly: entry.tcpOnly,
            pinned: true,
            iconDataUrl: entry.iconDataUrl ?? null,
            ...patch,
          };

      return saveAppRuleOptimistic(entry.key, rule);
    },
    [getAppRules, saveAppRuleOptimistic],
  );

  const handleToggleVpn = useCallback(
    (entry: MergedAppEntry, next: boolean) => {
      // Disabling VPN also disables Kill-Switch so UI never shows stale protection.
      void upsertRule(
        entry,
        next
          ? { enabled: true, pinned: true }
          : {
              enabled: false,
              killSwitch: false,
              killSwitchPersistent: false,
              pinned: entry.pinned,
            },
      );
    },
    [upsertRule],
  );

  const handleToggleKillSwitch = useCallback(
    (entry: MergedAppEntry, next: boolean) => {
      void upsertRule(entry, {
        killSwitch: next,
        killSwitchPersistent: next ? entry.killSwitchPersistent : false,
        enabled: next ? true : entry.enabled,
        pinned: true,
      });
    },
    [upsertRule],
  );

  const handleTogglePersistent = useCallback(
    (entry: MergedAppEntry, next: boolean) => {
      void upsertRule(entry, { killSwitchPersistent: next });
    },
    [upsertRule],
  );

  const handleToggleTcpOnly = useCallback(
    (entry: MergedAppEntry, next: boolean) => {
      void upsertRule(entry, {
        tcpOnly: next,
        enabled: next ? true : entry.enabled,
        pinned: true,
      });
    },
    [upsertRule],
  );

  const handleExpandToFolder = useCallback(
    async (entry: MergedAppEntry, folderPath: string) => {
      if (expandingKeysRef.current.has(entry.key)) return;
      expandingKeysRef.current.add(entry.key);
      try {
        if (!entry.ruleId) {
          const ok = await upsertRule(entry, {
            target: { kind: "pathPrefix", prefix: folderPath },
            pinned: true,
          });
          if (ok) {
            notify(UI_MESSAGES.appFolderExpanded(entry.displayName), "ok");
          }
          return;
        }
        const updatedRules = await larkApi.expandAppRuleToFolder(entry.ruleId, folderPath);
        setAppRulesOptimistic(() => (Array.isArray(updatedRules) ? updatedRules : getAppRules()));
        notify(UI_MESSAGES.appFullFolderExpanded(entry.displayName), "ok");
      } catch (err) {
        notify(formatError(err), "error");
      } finally {
        expandingKeysRef.current.delete(entry.key);
      }
    },
    [getAppRules, notify, setAppRulesOptimistic, upsertRule],
  );

  const handleNarrowToFile = useCallback(
    (entry: MergedAppEntry) => {
      const exePath = entry.primaryExecutablePath?.trim();
      if (!exePath) return;
      void upsertRule(entry, {
        target: { kind: "exactPath", path: exePath },
      }).then((saved) => {
        if (saved) {
          notify(UI_MESSAGES.appNarrowedToExe(entry.displayName), "info");
        }
      });
    },
    [notify, upsertRule],
  );

  const handleRemoveRule = useCallback(
    (item: MergedAppEntry) => {
      if (!item.ruleId) return;
      void deleteAppRuleOptimistic(item.key, item.ruleId);
    },
    [deleteAppRuleOptimistic],
  );

  const handleAppAdded = useCallback(() => {
    void Promise.all([refreshAppRules(), refreshStatus()]).catch((err) => notify(formatError(err), "error"));
    notify(UI_MESSAGES.appAdded, "ok");
  }, [notify, refreshAppRules, refreshStatus]);

  return {
    handleToggleVpn,
    handleToggleKillSwitch,
    handleTogglePersistent,
    handleToggleTcpOnly,
    handleExpandToFolder,
    handleNarrowToFile,
    handleRemoveRule,
    handleAppAdded,
  };
}
