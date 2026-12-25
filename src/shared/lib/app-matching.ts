/**
 * Windows path normalization, wildcard/MSIX matching, and rule-to-process matching helpers.
 */

import type { AppRule, AppTarget, RunningProcessInfo } from "@/shared/api/types";
import { formatTargetSummary, getAppTargetKey } from "./format";

export function normalizeWinPath(value: unknown): string {
  if (typeof value !== "string") return "";
  return value.trim().toLowerCase().replace(/\//g, "\\").replace(/\\+$/, "");
}

export function getMsixPackageFamilyName(target: AppTarget | null | undefined): string {
  if (target?.kind !== "msixPackageFamily") return "";
  return typeof target.packageFamilyName === "string" ? target.packageFamilyName.trim() : "";
}

export function safeTargetSummary(target: AppTarget | null | undefined): string {
  if (!target || typeof target !== "object") return "";
  if (target.kind === "msixPackageFamily") {
    return getMsixPackageFamilyName(target);
  }
  const summary = formatTargetSummary(target);
  return typeof summary === "string" ? summary : "";
}

export function getRuleBusyKey(rule: AppRule): string {
  return getAppTargetKey(rule.target) || `rule:${rule.id}`;
}

export function wildcardMatchesPath(pattern: unknown, path: unknown): boolean {
  const normPattern = normalizeWinPath(pattern);
  const normPath = normalizeWinPath(path);
  if (!normPattern || !normPath) return false;
  const escaped = normPattern
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*/g, ".*")
    .replace(/\?/g, ".");
  try {
    return new RegExp(`^${escaped}$`, "i").test(normPath);
  } catch {
    return false;
  }
}

export function ruleMatchesProcess(
  rule: AppRule,
  runningProcess: RunningProcessInfo,
  options: { matchSuggestedTarget?: boolean } = {},
): boolean {
  if (!rule?.target || !runningProcess) return false;

  if (options.matchSuggestedTarget !== false) {
    const processKey = getAppTargetKey(runningProcess.suggestedTarget);
    const ruleKey = getAppTargetKey(rule.target);
    if (processKey && ruleKey && processKey === ruleKey) {
      return true;
    }
  }

  const processPath = normalizeWinPath(runningProcess.executablePath);
  const { target } = rule;

  switch (target.kind) {
    case "exactPath": {
      const exact = normalizeWinPath(target.path);
      return Boolean(processPath && exact) && processPath === exact;
    }
    case "pathPrefix":
      return matchesPrefixPath(processPath, target.prefix);
    case "wildcardPattern":
      return wildcardMatchesPath(target.pattern, runningProcess.executablePath);
    case "msixPackageFamily":
      return matchesMsixTarget(target, runningProcess, processPath);
    default:
      return false;
  }
}

export function collectActivePidsForRule(rule: AppRule, processes: RunningProcessInfo[]): Set<number> {
  const pids = new Set<number>();
  for (const item of processes) {
    if (item && typeof item === "object" && item.hasActiveSockets && ruleMatchesProcess(rule, item)) {
      pids.add(item.pid);
    }
  }
  return pids;
}

function matchesPrefixPath(processPath: string, rawPrefix: unknown): boolean {
  const prefix = normalizeWinPath(rawPrefix);
  return Boolean(processPath && prefix) && (processPath === prefix || processPath.startsWith(`${prefix}\\`));
}

function matchesMsixTarget(
  target: Extract<AppTarget, { kind: "msixPackageFamily" }>,
  runningProcess: RunningProcessInfo,
  processPath: string,
): boolean {
  const rulePfn = getMsixPackageFamilyName(target).toLowerCase();
  const processPfn =
    typeof runningProcess.packageFamilyName === "string" ? runningProcess.packageFamilyName.trim().toLowerCase() : "";
  if (processPfn && rulePfn && processPfn === rulePfn) {
    return true;
  }
  if (!processPath) return false;
  const prefixes = Array.isArray(target.extraDataPrefixes) ? target.extraDataPrefixes : [];
  return prefixes.some((rawPrefix) => matchesPrefixPath(processPath, rawPrefix));
}
