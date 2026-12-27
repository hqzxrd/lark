/**
 * Pure view-model builders for Dashboard warnings, active profile resolution, and pinned apps.
 */

import { WARNING_CODES } from "@/shared/api/constants";
import type { AppRule, Profile, RunningProcessInfo, RuntimeStatus } from "@/shared/api/types";
import { type FormattedWarning, formatError, formatWarning, UI_MESSAGES } from "@/shared/i18n";
import { ruleMatchesProcess } from "@/shared/lib/app-matching";

export const MAX_HOME_APPS = 6;

export interface HomeAppItem {
  rule: AppRule;
  isRunning: boolean;
  hasOpenSockets: boolean;
  iconDataUrl: string | null;
}

export function buildDisplayWarnings(status: RuntimeStatus): FormattedWarning[] {
  const list = status.warnings.map(formatWarning);
  if (status.lastError && (status.state === "error" || status.state === "degraded")) {
    const formattedError = formatError(status.lastError);
    if (!list.some((w) => w.detail === formattedError)) {
      list.unshift({
        code: status.state === "error" ? WARNING_CODES.RUNTIME_ERROR : WARNING_CODES.RUNTIME_DEGRADED,
        title: status.state === "error" ? UI_MESSAGES.runtimeErrorTitle : UI_MESSAGES.runtimeDegradedTitle,
        detail: formattedError,
        severity: status.state === "error" ? "error" : "warn",
      });
    }
  }
  return list;
}

export function resolveActiveProfile(
  profiles: Profile[],
  statusProfileId: string | null,
  settingsProfileId: string | null,
): Profile | null {
  const primaryId = statusProfileId ?? settingsProfileId;
  if (primaryId) {
    const found = profiles.find((p) => p.id === primaryId);
    if (found) return found;
  }
  if (settingsProfileId && settingsProfileId !== statusProfileId) {
    return profiles.find((p) => p.id === settingsProfileId) ?? null;
  }
  return null;
}

export function selectHomeAppRules(appRules: AppRule[]): AppRule[] {
  const visible = appRules.filter((r) => r.enabled || r.killSwitch || r.pinned);
  const sorted = [...visible].sort((a, b) => {
    if (a.enabled !== b.enabled) return a.enabled ? -1 : 1;
    if (a.killSwitch !== b.killSwitch) return a.killSwitch ? -1 : 1;
    return (a.displayName || "").localeCompare(b.displayName || "", "ru", {
      sensitivity: "base",
    });
  });
  return sorted.slice(0, MAX_HOME_APPS);
}

export function buildHomeApps(appRules: AppRule[], runningProcesses: RunningProcessInfo[] | null): HomeAppItem[] {
  return selectHomeAppRules(appRules).map((rule) => {
    const matched = runningProcesses
      ? runningProcesses.filter((p) => ruleMatchesProcess(rule, p, { matchSuggestedTarget: false }))
      : [];
    return {
      rule,
      isRunning: runningProcesses ? matched.length > 0 : true,
      hasOpenSockets: matched.some((p) => p.hasActiveSockets),
      iconDataUrl: rule.iconDataUrl ?? matched.find((p) => p.iconDataUrl)?.iconDataUrl ?? null,
    };
  });
}
