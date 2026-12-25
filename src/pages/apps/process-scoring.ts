/**
 * Merges running processes with saved per-app rules, selecting a primary process per entry
 * and sorting/filtering the resulting list for the Apps page.
 */

import type { MergedAppEntry } from "@/entities/app-process/AppRow";
import type { AppRule, AppTarget, RunningProcessInfo } from "@/shared/api/types";
import {
  getMsixPackageFamilyName,
  normalizeWinPath,
  ruleMatchesProcess,
  safeTargetSummary,
} from "@/shared/lib/app-matching";
import { getAppTargetKey } from "@/shared/lib/format";

export type FilterMode = "all" | "active" | "running";

const HELPER_PROCESS_PENALTY = -1000;
const ICON_PRESENCE_BONUS = 30;
const PATH_PREFIX_DEPTH_PENALTY = 25;
const MSIX_DEPTH_PENALTY = 10;
const EXACT_STEM_MATCH_BONUS = 400;
const PARTIAL_STEM_MATCH_BONUS = 200;
const MIN_EXACT_STEM_LENGTH = 2;
const MIN_PARTIAL_STEM_LENGTH = 3;

const HELPER_EXACT_STEMS = new Set([
  "update",
  "updater",
  "openconsole",
  "rg",
  "conhost",
  "elevate",
  "squirrel",
  "uninstall",
  "unins000",
]);

export function mergeProcessesAndRules(input: {
  running: RunningProcessInfo[];
  appRules: AppRule[];
  isVpnActive: boolean;
  restartHintKeys: Set<string>;
}): MergedAppEntry[] {
  const { running, appRules, isVpnActive, restartHintKeys } = input;
  const matchedRuleIds = new Set<string>();
  const byKey = new Map<string, MergedAppEntry>();
  const bestScoreByKey = new Map<string, number>();

  for (const runningProcess of running) {
    if (!runningProcess || typeof runningProcess !== "object") continue;
    const rule = findBestMatchingRule(runningProcess, appRules);
    if (rule) matchedRuleIds.add(rule.id);

    const fallbackTarget: AppTarget = runningProcess.suggestedTarget ?? {
      kind: "exactPath",
      path: runningProcess.executablePath ?? "",
    };
    const canonicalTarget = rule?.target ?? fallbackTarget;
    const key = computeRunningEntryKey(canonicalTarget, rule, runningProcess);
    const processScore = scoreProcessAsPrimary(runningProcess, canonicalTarget);
    const existing = byKey.get(key);

    if (existing) {
      updateExistingRunningEntry(existing, runningProcess, rule, processScore, bestScoreByKey);
      continue;
    }

    const processDisplayName =
      runningProcess.displayName || runningProcess.name || runningProcess.executablePath || "Приложение";
    bestScoreByKey.set(key, processScore);
    byKey.set(key, {
      key,
      ruleId: rule?.id ?? null,
      displayName: rule?.displayName || processDisplayName,
      target: canonicalTarget,
      primaryExecutablePath: runningProcess.executablePath || null,
      iconDataUrl: rule?.iconDataUrl ?? runningProcess.iconDataUrl ?? null,
      isRunning: true,
      hasActiveSockets: Boolean(runningProcess.hasActiveSockets),
      needsRestart: isVpnActive && restartHintKeys.has(key),
      isElevatedOrProtected: Boolean(runningProcess.isElevatedOrProtected),
      enabled: rule?.enabled ?? false,
      killSwitch: rule?.killSwitch ?? false,
      killSwitchPersistent: rule?.killSwitchPersistent ?? false,
      tcpOnly: rule?.tcpOnly ?? false,
      pinned: rule?.pinned ?? false,
    });
  }

  mergeSavedRulesIntoMap(appRules, matchedRuleIds, byKey);

  return Array.from(byKey.values()).sort((a, b) => {
    if (a.enabled !== b.enabled) return a.enabled ? -1 : 1;
    if (a.killSwitch !== b.killSwitch) return a.killSwitch ? -1 : 1;
    if (a.isRunning !== b.isRunning) return a.isRunning ? -1 : 1;
    return (a.displayName || "").localeCompare(b.displayName || "", "ru", {
      sensitivity: "base",
    });
  });
}

export function filterMergedApps(entries: MergedAppEntry[], filter: FilterMode, query: string): MergedAppEntry[] {
  const q = query.trim().toLowerCase();
  return entries.filter((item) => {
    if (filter === "active" && !item.enabled && !item.killSwitch) return false;
    if (filter === "running" && !item.isRunning) return false;
    if (!q) return true;
    return (
      (item.displayName || "").toLowerCase().includes(q) || safeTargetSummary(item.target).toLowerCase().includes(q)
    );
  });
}

function getTargetSpecificity(target: AppTarget): number {
  switch (target.kind) {
    case "exactPath":
      return 4;
    case "msixPackageFamily":
      return 3;
    case "wildcardPattern":
      return 2;
    case "pathPrefix":
      return 1;
    default:
      return 0;
  }
}

function compareMatchingRules(a: AppRule, b: AppRule): number {
  const specDiff = getTargetSpecificity(b.target) - getTargetSpecificity(a.target);
  if (specDiff !== 0) return specDiff;
  if (a.enabled !== b.enabled) return b.enabled ? 1 : -1;
  if (a.pinned !== b.pinned) return b.pinned ? 1 : -1;
  if (a.target.kind === "pathPrefix" && b.target.kind === "pathPrefix") {
    return normalizeWinPath(b.target.prefix).length - normalizeWinPath(a.target.prefix).length;
  }
  return 0;
}

function findBestMatchingRule(runningProcess: RunningProcessInfo, rules: AppRule[]): AppRule | null {
  let best: AppRule | null = null;
  for (const r of rules) {
    if (!r || typeof r !== "object" || !ruleMatchesProcess(r, runningProcess)) {
      continue;
    }
    if (!best || compareMatchingRules(best, r) > 0) {
      best = r;
    }
  }
  return best;
}

function isHelperProcessStem(stem: string): boolean {
  if (!stem) return false;
  if (HELPER_EXACT_STEMS.has(stem)) return true;
  return stem.includes("language_server") || stem.includes("crashpad") || stem.includes("helper");
}

function compactIdentifier(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9а-яё]/gi, "");
}

function scoreStemMatch(
  compactStem: string,
  isHelper: boolean,
  primaryCandidate: string,
  options?: { requireMinCandidateLen?: boolean; secondaryContainer?: string },
): number {
  if (isHelper || compactStem.length < MIN_EXACT_STEM_LENGTH) return 0;
  if (options?.requireMinCandidateLen && primaryCandidate.length < MIN_EXACT_STEM_LENGTH) {
    return 0;
  }
  if (primaryCandidate && compactStem === primaryCandidate) {
    return EXACT_STEM_MATCH_BONUS;
  }
  if (compactStem.length < MIN_PARTIAL_STEM_LENGTH) return 0;
  const matchesPrimary =
    Boolean(primaryCandidate) && (primaryCandidate.includes(compactStem) || compactStem.includes(primaryCandidate));
  const secondary = options?.secondaryContainer ?? "";
  const matchesSecondary = Boolean(secondary) && secondary.includes(compactStem);
  if (matchesPrimary || matchesSecondary) {
    return PARTIAL_STEM_MATCH_BONUS;
  }
  return 0;
}

function scorePathPrefixTarget(processPath: string, compactStem: string, isHelper: boolean, prefixRaw: string): number {
  let delta = 0;
  const prefix = normalizeWinPath(prefixRaw);
  if (prefix && processPath.startsWith(`${prefix}\\`)) {
    const rel = processPath.slice(prefix.length + 1);
    delta -= rel.split("\\").length * PATH_PREFIX_DEPTH_PENALTY;
  }
  const folderName = prefix.split("\\").pop() ?? "";
  const compactFolder = compactIdentifier(folderName);
  delta += scoreStemMatch(compactStem, isHelper, compactFolder, {
    requireMinCandidateLen: true,
  });
  return delta;
}

function scoreMsixTarget(processPath: string, compactStem: string, isHelper: boolean, target: AppTarget): number {
  let delta = 0;
  const pfn = getMsixPackageFamilyName(target).toLowerCase();
  const pkgId = pfn.split("_")[0] ?? "";
  const pkgParts = pkgId
    .split(".")
    .map((s) => compactIdentifier(s))
    .filter(Boolean);
  const lastPart = pkgParts[pkgParts.length - 1] ?? "";
  const compactPkg = compactIdentifier(pkgId);

  delta += scoreStemMatch(compactStem, isHelper, lastPart, {
    secondaryContainer: compactPkg,
  });
  if (processPath) {
    delta -= processPath.split("\\").length * MSIX_DEPTH_PENALTY;
  }
  return delta;
}

function scoreProcessAsPrimary(runningProcess: RunningProcessInfo, target: AppTarget): number {
  const processPath = normalizeWinPath(runningProcess.executablePath);
  const fileName = processPath.split("\\").pop() || (runningProcess.name ?? "").trim().toLowerCase();
  const stem = fileName.replace(/\.exe$/i, "");
  const compactStem = compactIdentifier(stem);
  const isHelper = isHelperProcessStem(stem);

  let score = isHelper ? HELPER_PROCESS_PENALTY : 0;
  if (runningProcess.iconDataUrl) score += ICON_PRESENCE_BONUS;

  if (target.kind === "pathPrefix") {
    score += scorePathPrefixTarget(processPath, compactStem, isHelper, target.prefix);
  } else if (target.kind === "msixPackageFamily") {
    score += scoreMsixTarget(processPath, compactStem, isHelper, target);
  }
  return score;
}

function computeRunningEntryKey(
  canonicalTarget: AppTarget,
  rule: AppRule | null,
  runningProcess: RunningProcessInfo,
): string {
  const canonicalKey = getAppTargetKey(canonicalTarget);
  if (canonicalKey) return canonicalKey;
  if (rule) return `rule:${rule.id}`;
  const pathFallback = normalizeWinPath(runningProcess.executablePath) || runningProcess.name || "unknown";
  return `process:${runningProcess.pid}:${pathFallback}`;
}

function updateExistingRunningEntry(
  existing: MergedAppEntry,
  runningProcess: RunningProcessInfo,
  rule: AppRule | null,
  processScore: number,
  bestScoreByKey: Map<string, number>,
) {
  existing.isRunning = true;
  existing.hasActiveSockets = existing.hasActiveSockets || Boolean(runningProcess.hasActiveSockets);
  existing.isElevatedOrProtected = existing.isElevatedOrProtected || Boolean(runningProcess.isElevatedOrProtected);

  const prevScore = bestScoreByKey.get(existing.key) ?? Number.NEGATIVE_INFINITY;
  if (processScore > prevScore) {
    bestScoreByKey.set(existing.key, processScore);
    if (runningProcess.executablePath) {
      existing.primaryExecutablePath = runningProcess.executablePath;
    }
    if (!rule) {
      existing.displayName =
        runningProcess.displayName || runningProcess.name || runningProcess.executablePath || "Приложение";
      if (runningProcess.iconDataUrl) {
        existing.iconDataUrl = runningProcess.iconDataUrl;
      }
    } else if (!rule.iconDataUrl && runningProcess.iconDataUrl) {
      existing.iconDataUrl = runningProcess.iconDataUrl;
    }
  } else if (!existing.iconDataUrl && runningProcess.iconDataUrl) {
    existing.iconDataUrl = runningProcess.iconDataUrl;
  }
}

function shouldPromoteSavedRule(existing: MergedAppEntry, rule: AppRule): boolean {
  if (existing.isRunning) return false;
  const ruleEnabled = Number(Boolean(rule.enabled));
  const existingEnabled = Number(existing.enabled);
  if (ruleEnabled > existingEnabled) return true;
  if (ruleEnabled === existingEnabled) {
    return Number(Boolean(rule.pinned)) > Number(existing.pinned);
  }
  return false;
}

function applySavedRuleToExisting(existing: MergedAppEntry, rule: AppRule): void {
  if (!existing.iconDataUrl && rule.iconDataUrl) {
    existing.iconDataUrl = rule.iconDataUrl;
  }
  if (!shouldPromoteSavedRule(existing, rule)) return;
  existing.ruleId = rule.id;
  existing.displayName = rule.displayName || safeTargetSummary(rule.target) || existing.displayName;
  existing.target = rule.target;
  existing.iconDataUrl = rule.iconDataUrl ?? existing.iconDataUrl;
  existing.enabled = Boolean(rule.enabled);
  existing.killSwitch = Boolean(rule.killSwitch);
  existing.killSwitchPersistent = Boolean(rule.killSwitchPersistent);
  existing.tcpOnly = Boolean(rule.tcpOnly);
  existing.pinned = Boolean(rule.pinned);
}

function mergeSavedRulesIntoMap(appRules: AppRule[], matchedRuleIds: Set<string>, byKey: Map<string, MergedAppEntry>) {
  for (const rule of appRules) {
    if (!rule || typeof rule !== "object" || matchedRuleIds.has(rule.id)) {
      continue;
    }
    const key = getAppTargetKey(rule.target) || `rule:${rule.id}`;
    const existing = byKey.get(key);
    if (existing) {
      applySavedRuleToExisting(existing, rule);
      continue;
    }
    byKey.set(key, {
      key,
      ruleId: rule.id,
      displayName: rule.displayName || safeTargetSummary(rule.target) || "Приложение",
      target: rule.target,
      iconDataUrl: rule.iconDataUrl ?? null,
      isRunning: false,
      hasActiveSockets: false,
      needsRestart: false,
      isElevatedOrProtected: false,
      enabled: Boolean(rule.enabled),
      killSwitch: Boolean(rule.killSwitch),
      killSwitchPersistent: Boolean(rule.killSwitchPersistent),
      tcpOnly: Boolean(rule.tcpOnly),
      pinned: Boolean(rule.pinned),
    });
  }
}
