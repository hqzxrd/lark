import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AppWindow,
  ArrowsClockwise,
  CircleNotch,
  MagnifyingGlass,
} from "@phosphor-icons/react";
import { useApp } from "@/app/providers";
import {
  AppRow,
  type MergedAppEntry,
} from "@/entities/app-process/AppRow";
import { AddAppMenu } from "@/features/pick-apps/AddAppMenu";
import { larkApi } from "@/shared/api/tauri";
import type {
  AppFolderScopeInfo,
  AppRule,
  AppTarget,
  RunningProcessInfo,
} from "@/shared/api/types";
import {
  cn,
  formatError,
  formatTargetSummary,
  getAppTargetKey,
} from "@/shared/lib/format";
import { Button } from "@/shared/ui/Button";
import { EmptyState } from "@/shared/ui/EmptyState";
import { Tooltip } from "@/shared/ui/Tooltip";

type FilterMode = "all" | "active" | "running";

type LegacyMsixTarget = {
  kind: "msixPackageFamily";
  packageFamilyName?: string;
  package_family_name?: string;
  extraDataPrefixes?: string[];
  extra_data_prefixes?: string[];
};

function normalizePath(value: unknown): string {
  if (typeof value !== "string") return "";
  return value.trim().toLowerCase().replace(/\//g, "\\").replace(/\\+$/, "");
}

function getMsixPackageFamilyName(target: AppTarget | null | undefined): string {
  if (!target || target.kind !== "msixPackageFamily") return "";
  const raw = target as LegacyMsixTarget;
  const pfn = raw.packageFamilyName ?? raw.package_family_name;
  return typeof pfn === "string" ? pfn.trim() : "";
}

function safeTargetSummary(target: AppTarget | null | undefined): string {
  if (!target || typeof target !== "object") return "";
  if (target.kind === "msixPackageFamily") {
    return getMsixPackageFamilyName(target);
  }
  const summary = formatTargetSummary(target);
  return typeof summary === "string" ? summary : "";
}

function targetKey(target: AppTarget | null | undefined): string {
  if (!target || typeof target !== "object") return "";
  switch (target.kind) {
    case "exactPath": {
      const path = normalizePath(target.path);
      return path ? `exact:${path}` : "";
    }
    case "pathPrefix": {
      const prefix = normalizePath(target.prefix);
      return prefix ? `prefix:${prefix}` : "";
    }
    case "wildcardPattern": {
      const pattern = normalizePath(target.pattern);
      return pattern ? `wild:${pattern}` : "";
    }
    case "msixPackageFamily": {
      const pfn = getMsixPackageFamilyName(target).toLowerCase();
      return pfn ? `msix:${pfn}` : "";
    }
    default:
      return "";
  }
}

function wildcardMatches(pattern: unknown, path: unknown): boolean {
  const normPattern = normalizePath(pattern);
  const normPath = normalizePath(path);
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

function processMatchesRule(proc: RunningProcessInfo, rule: AppRule): boolean {
  if (!proc || !rule || !rule.target) return false;
  const procPath = normalizePath(proc.executablePath);
  const { target } = rule;

  const procKey = targetKey(proc.suggestedTarget);
  const ruleKey = targetKey(target);
  if (procKey && ruleKey && procKey === ruleKey) {
    return true;
  }

  switch (target.kind) {
    case "exactPath": {
      const exact = normalizePath(target.path);
      return Boolean(procPath && exact) && procPath === exact;
    }
    case "pathPrefix": {
      const prefix = normalizePath(target.prefix);
      return (
        Boolean(procPath && prefix) &&
        (procPath === prefix || procPath.startsWith(`${prefix}\\`))
      );
    }
    case "wildcardPattern":
      return wildcardMatches(target.pattern, proc.executablePath);
    case "msixPackageFamily": {
      const rulePfn = getMsixPackageFamilyName(target).toLowerCase();
      const procPfn =
        typeof proc.packageFamilyName === "string"
          ? proc.packageFamilyName.trim().toLowerCase()
          : "";
      if (procPfn && rulePfn && procPfn === rulePfn) {
        return true;
      }
      const msix = target as unknown as LegacyMsixTarget;
      const prefixes = msix.extraDataPrefixes ?? msix.extra_data_prefixes;
      if (procPath && Array.isArray(prefixes)) {
        for (const rawPrefix of prefixes) {
          const prefix = normalizePath(rawPrefix);
          if (
            prefix &&
            (procPath === prefix || procPath.startsWith(`${prefix}\\`))
          ) {
            return true;
          }
        }
      }
      return false;
    }
    default:
      return false;
  }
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
  const specDiff =
    getTargetSpecificity(b.target) - getTargetSpecificity(a.target);
  if (specDiff !== 0) return specDiff;
  if (a.enabled !== b.enabled) return b.enabled ? 1 : -1;
  if (a.pinned !== b.pinned) return b.pinned ? 1 : -1;
  if (a.target.kind === "pathPrefix" && b.target.kind === "pathPrefix") {
    return (
      normalizePath(b.target.prefix).length -
      normalizePath(a.target.prefix).length
    );
  }
  return 0;
}

function findBestMatchingRule(
  proc: RunningProcessInfo,
  rules: AppRule[]
): AppRule | null {
  let best: AppRule | null = null;
  for (const r of rules) {
    if (!r || typeof r !== "object" || !processMatchesRule(proc, r)) continue;
    if (!best || compareMatchingRules(best, r) > 0) {
      best = r;
    }
  }
  return best;
}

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

function isHelperProcessStem(stem: string): boolean {
  if (!stem) return false;
  if (HELPER_EXACT_STEMS.has(stem)) return true;
  return (
    stem.includes("language_server") ||
    stem.includes("crashpad") ||
    stem.includes("helper")
  );
}

function compactIdentifier(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9а-яё]/gi, "");
}

function scoreProcessAsPrimary(
  proc: RunningProcessInfo,
  target: AppTarget
): number {
  const procPath = normalizePath(proc.executablePath);
  const fileName =
    procPath.split("\\").pop() || (proc.name ?? "").trim().toLowerCase();
  const stem = fileName.replace(/\.exe$/i, "");
  const compactStem = compactIdentifier(stem);
  const isHelper = isHelperProcessStem(stem);

  let score = isHelper ? -1000 : 0;
  if (proc.iconDataUrl) {
    score += 30;
  }

  if (target.kind === "pathPrefix") {
    const prefix = normalizePath(target.prefix);
    if (prefix && procPath.startsWith(`${prefix}\\`)) {
      const rel = procPath.slice(prefix.length + 1);
      const depth = rel.split("\\").length;
      score -= depth * 25;
    }
    const folderName = prefix.split("\\").pop() ?? "";
    const compactFolder = compactIdentifier(folderName);
    if (!isHelper && compactStem.length >= 2 && compactFolder.length >= 2) {
      if (compactStem === compactFolder) {
        score += 400;
      } else if (
        compactStem.length >= 3 &&
        (compactFolder.includes(compactStem) ||
          compactStem.includes(compactFolder))
      ) {
        score += 200;
      }
    }
  } else if (target.kind === "msixPackageFamily") {
    const pfn = getMsixPackageFamilyName(target).toLowerCase();
    const pkgId = pfn.split("_")[0] ?? "";
    const pkgParts = pkgId
      .split(".")
      .map((s) => compactIdentifier(s))
      .filter(Boolean);
    const lastPart = pkgParts[pkgParts.length - 1] ?? "";
    const compactPkg = compactIdentifier(pkgId);
    if (!isHelper && compactStem.length >= 2) {
      if (lastPart && compactStem === lastPart) {
        score += 400;
      } else if (
        compactStem.length >= 3 &&
        ((lastPart &&
          (lastPart.includes(compactStem) ||
            compactStem.includes(lastPart))) ||
          (compactPkg && compactPkg.includes(compactStem)))
      ) {
        score += 200;
      }
    }
    if (procPath) {
      score -= procPath.split("\\").length * 10;
    }
  }

  return score;
}

export function AppsPage() {
  const {
    status,
    appRules,
    applyingChanges,
    busyAppKeys,
    restartHintKeys,
    saveAppRuleOptimistic,
    deleteAppRuleOptimistic,
    setAppRulesOptimistic,
    reportRunningProcesses,
    refreshAppRules,
    refreshStatus,
    notify,
  } = useApp();
  const [running, setRunning] = useState<RunningProcessInfo[]>([]);
  const [folderScopesByRuleId, setFolderScopesByRuleId] = useState<
    Record<string, AppFolderScopeInfo>
  >({});
  const [refreshing, setRefreshing] = useState(false);
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<FilterMode>("all");

  const mountedRef = useRef(true);
  const loadSeqRef = useRef(0);
  const scopeSeqRef = useRef(0);
  const appRulesRef = useRef(appRules);
  appRulesRef.current = appRules;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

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
    [notify, reportRunningProcesses]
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
    [appRules]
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
          if (item && item.appId) {
            map[item.appId] = item;
          }
        }
        setFolderScopesByRuleId(map);
      })
      .catch(() => {});
  }, [exactRulesFingerprint]);

  useEffect(() => {
    const onFocus = () => {
      void loadRunning(true);
    };
    const onVisibility = () => {
      if (document.visibilityState === "visible") {
        void loadRunning(true);
      }
    };
    window.addEventListener("focus", onFocus);
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      window.removeEventListener("focus", onFocus);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [loadRunning]);

  const isVpnActive =
    status.state === "connected" || status.state === "degraded";

  const entries = useMemo<MergedAppEntry[]>(() => {
    const matchedRuleIds = new Set<string>();
    const byKey = new Map<string, MergedAppEntry>();
    const bestScoreByKey = new Map<string, number>();

    // Deduplicate running processes first and match against the most specific AppRule
    for (const proc of running) {
      if (!proc || typeof proc !== "object") continue;
      const rule = findBestMatchingRule(proc, appRules);
      if (rule) matchedRuleIds.add(rule.id);

      const fallbackTarget: AppTarget = proc.suggestedTarget ?? {
        kind: "exactPath",
        path: proc.executablePath ?? "",
      };
      // Stable canonical key so first-time save of a running process never changes React `key`
      const canonicalTarget = rule?.target ?? fallbackTarget;
      const key =
        getAppTargetKey(canonicalTarget) ||
        (rule
          ? `rule:${rule.id}`
          : `proc:${proc.pid}:${normalizePath(proc.executablePath) || proc.name || "unknown"}`);

      const procScore = scoreProcessAsPrimary(proc, canonicalTarget);
      const procDisplayName =
        proc.displayName || proc.name || proc.executablePath || "Приложение";

      const existing = byKey.get(key);
      if (existing) {
        existing.isRunning = true;
        existing.hasActiveSockets =
          existing.hasActiveSockets || Boolean(proc.hasActiveSockets);
        existing.isElevatedOrProtected =
          existing.isElevatedOrProtected || Boolean(proc.isElevatedOrProtected);

        const prevScore = bestScoreByKey.get(key) ?? Number.NEGATIVE_INFINITY;
        if (procScore > prevScore) {
          bestScoreByKey.set(key, procScore);
          if (proc.executablePath) {
            existing.primaryExecutablePath = proc.executablePath;
          }
          if (!rule) {
            existing.displayName = procDisplayName;
            if (proc.iconDataUrl) {
              existing.iconDataUrl = proc.iconDataUrl;
            }
          } else if (!rule.iconDataUrl && proc.iconDataUrl) {
            existing.iconDataUrl = proc.iconDataUrl;
          }
        } else if (!existing.iconDataUrl && proc.iconDataUrl) {
          existing.iconDataUrl = proc.iconDataUrl;
        }
      } else {
        bestScoreByKey.set(key, procScore);
        byKey.set(key, {
          key,
          ruleId: rule?.id ?? null,
          displayName: rule?.displayName || procDisplayName,
          target: canonicalTarget,
          primaryExecutablePath: proc.executablePath || null,
          iconDataUrl: rule?.iconDataUrl ?? proc.iconDataUrl ?? null,
          isRunning: true,
          hasActiveSockets: Boolean(proc.hasActiveSockets),
          needsRestart: isVpnActive && restartHintKeys.has(key),
          isElevatedOrProtected: Boolean(proc.isElevatedOrProtected),
          enabled: rule?.enabled ?? false,
          killSwitch: rule?.killSwitch ?? false,
          killSwitchPersistent: rule?.killSwitchPersistent ?? false,
          tcpOnly: rule?.tcpOnly ?? false,
          pinned: rule?.pinned ?? false,
        });
      }
    }

    // Add pinned/saved AppRules not currently running (never overwrite running entries)
    for (const rule of appRules) {
      if (!rule || typeof rule !== "object" || matchedRuleIds.has(rule.id)) {
        continue;
      }
      const key = getAppTargetKey(rule.target) || `rule:${rule.id}`;
      const existing = byKey.get(key);
      if (existing) {
        if (!existing.iconDataUrl && rule.iconDataUrl) {
          existing.iconDataUrl = rule.iconDataUrl;
        }
        if (
          !existing.isRunning &&
          (Number(Boolean(rule.enabled)) > Number(existing.enabled) ||
            (Boolean(rule.enabled) === existing.enabled &&
              Number(Boolean(rule.pinned)) > Number(existing.pinned)))
        ) {
          existing.ruleId = rule.id;
          existing.displayName =
            rule.displayName ||
            safeTargetSummary(rule.target) ||
            existing.displayName;
          existing.target = rule.target;
          existing.iconDataUrl = rule.iconDataUrl ?? existing.iconDataUrl;
          existing.enabled = Boolean(rule.enabled);
          existing.killSwitch = Boolean(rule.killSwitch);
          existing.killSwitchPersistent = Boolean(rule.killSwitchPersistent);
          existing.tcpOnly = Boolean(rule.tcpOnly);
          existing.pinned = Boolean(rule.pinned);
        }
        continue;
      }
      byKey.set(key, {
        key,
        ruleId: rule.id,
        displayName:
          rule.displayName || safeTargetSummary(rule.target) || "Приложение",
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

    return Array.from(byKey.values()).sort((a, b) => {
      if (a.enabled !== b.enabled) return a.enabled ? -1 : 1;
      if (a.killSwitch !== b.killSwitch) return a.killSwitch ? -1 : 1;
      if (a.isRunning !== b.isRunning) return a.isRunning ? -1 : 1;
      return (a.displayName || "").localeCompare(b.displayName || "", "ru", {
        sensitivity: "base",
      });
    });
  }, [appRules, isVpnActive, restartHintKeys, running]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return entries.filter((item) => {
      if (filter === "active" && !item.enabled && !item.killSwitch) return false;
      if (filter === "running" && !item.isRunning) return false;
      if (!q) return true;
      return (
        (item.displayName || "").toLowerCase().includes(q) ||
        safeTargetSummary(item.target).toLowerCase().includes(q)
      );
    });
  }, [entries, filter, query]);

  const upsertRule = useCallback(
    async (entry: MergedAppEntry, patch: Partial<AppRule>) => {
      const existing = entry.ruleId
        ? appRulesRef.current.find((r) => r.id === entry.ruleId) ?? null
        : null;
      const generatedId =
        typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
          ? crypto.randomUUID()
          : `app-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
      const rule: AppRule = existing
        ? { ...existing, ...patch }
        : {
            id: generatedId,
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

      await saveAppRuleOptimistic(entry.key, rule);
    },
    [saveAppRuleOptimistic]
  );

  const handleToggleVpn = useCallback(
    (entry: MergedAppEntry, next: boolean) => {
      // Disabling VPN for an app also disables Kill-Switch so UI never shows false-active
      // red Kill-Switch protection while Rust ignores disabled app rules.
      void upsertRule(
        entry,
        next
          ? { enabled: true, pinned: true }
          : {
              enabled: false,
              killSwitch: false,
              killSwitchPersistent: false,
              pinned: entry.pinned,
            }
      );
    },
    [upsertRule]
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
    [upsertRule]
  );

  const handleTogglePersistent = useCallback(
    (entry: MergedAppEntry, next: boolean) => {
      void upsertRule(entry, { killSwitchPersistent: next });
    },
    [upsertRule]
  );

  const handleToggleTcpOnly = useCallback(
    (entry: MergedAppEntry, next: boolean) => {
      void upsertRule(entry, {
        tcpOnly: next,
        enabled: next ? true : entry.enabled,
        pinned: true,
      });
    },
    [upsertRule]
  );

  const handleExpandToFolder = useCallback(
    async (entry: MergedAppEntry, folderPath: string) => {
      if (!entry.ruleId) {
        await upsertRule(entry, {
          target: { kind: "pathPrefix", prefix: folderPath },
          pinned: true,
        });
        notify(`Охвачена папка приложения: ${entry.displayName}`, "ok");
        return;
      }
      try {
        const updatedRules = await larkApi.expandAppRuleToFolder(
          entry.ruleId,
          folderPath
        );
        setAppRulesOptimistic(() =>
          Array.isArray(updatedRules) ? updatedRules : appRulesRef.current
        );
        notify(`Охвачена вся папка: ${entry.displayName}`, "ok");
      } catch (err) {
        notify(formatError(err), "error");
      }
    },
    [notify, setAppRulesOptimistic, upsertRule]
  );

  const handleNarrowToFile = useCallback(
    (entry: MergedAppEntry) => {
      const exePath = entry.primaryExecutablePath?.trim();
      if (!exePath) return;
      void upsertRule(entry, {
        target: { kind: "exactPath", path: exePath },
      }).then(() => {
        notify(`Сужено до одного .exe: ${entry.displayName}`, "info");
      });
    },
    [notify, upsertRule]
  );

  const handleRemoveRule = useCallback(
    async (entry: MergedAppEntry) => {
      if (!entry.ruleId) return;
      await deleteAppRuleOptimistic(entry.key, entry.ruleId);
    },
    [deleteAppRuleOptimistic]
  );

  const handleRemoveRuleClick = useCallback(
    (item: MergedAppEntry) => {
      void handleRemoveRule(item);
    },
    [handleRemoveRule]
  );

  const activeCount = entries.filter((e) => e.enabled).length;

  return (
    <div className="mx-auto flex h-full w-full max-w-[820px] flex-col gap-3.5 px-5 py-4">
      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <h1 className="text-[15px] font-semibold tracking-tight text-[var(--text-primary)]">
            Приложения
          </h1>
          <span className="rounded-md bg-[var(--surface-hover)] px-1.5 py-0.5 font-mono text-[11px] tabular-nums text-[var(--text-secondary)]">
            {activeCount} / {entries.length}
          </span>
          {(busyAppKeys.size > 0 || applyingChanges) && (
            <span className="animate-lark-fade inline-flex items-center gap-1 rounded-md border border-[var(--status-warn)]/25 bg-[var(--status-warn)]/10 px-2 py-0.5 text-[11px] font-medium text-[var(--status-warn)]">
              <CircleNotch weight="bold" className="h-3 w-3 animate-spin" />
              Применение…
            </span>
          )}
        </div>

        <div className="flex items-center gap-1.5">
          <Tooltip content="Обновить список процессов">
            <Button
              variant="ghost"
              size="icon"
              disabled={refreshing}
              onClick={() => void loadRunning()}
              aria-label="Обновить процессы"
            >
              <ArrowsClockwise
                weight="bold"
                className={cn("h-3.5 w-3.5", refreshing && "animate-spin")}
              />
            </Button>
          </Tooltip>
          <AddAppMenu
            onAdded={() => {
              void Promise.all([refreshAppRules(), refreshStatus()]).catch(
                (err) => notify(formatError(err), "error")
              );
              notify("Приложение добавлено", "ok");
            }}
            onError={(msg) => notify(msg, "error")}
          />
        </div>
      </div>

      {/* Search + Filters */}
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-[200px] flex-1">
          <MagnifyingGlass
            weight="bold"
            className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]"
          />
          <input
            type="text"
            data-lark-search="true"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Поиск приложений…"
            className="h-8 w-full rounded-lg border border-[var(--border)] bg-[var(--surface)] pr-3 pl-8 text-[12.5px] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--border-strong)] focus:outline-none select-text"
          />
        </div>

        <div className="flex items-center rounded-lg border border-[var(--border)] bg-[var(--surface)] p-0.5">
          {(
            [
              { id: "all", label: "Все" },
              { id: "active", label: "Активные VPN" },
              { id: "running", label: "Запущенные" },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setFilter(tab.id)}
              className={cn(
                "rounded-md px-2.5 py-1 text-[11.5px] font-medium transition-colors cursor-pointer",
                filter === tab.id
                  ? "bg-[var(--surface-hover)] text-[var(--text-primary)]"
                  : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
              )}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {/* Apps List */}
      <div className="min-h-0 flex-1 space-y-1.5 overflow-y-auto pr-0.5 pb-2">
        {refreshing && entries.length === 0 ? (
          <EmptyState
            icon={<CircleNotch weight="bold" className="h-5 w-5 animate-spin" />}
            title="Сканирование запущенных приложений…"
          />
        ) : filtered.length === 0 ? (
          <EmptyState
            icon={<AppWindow weight="duotone" className="h-5 w-5" />}
            title="Приложения не найдены"
          />
        ) : (
          filtered.map((entry) => (
            <AppRow
              key={entry.key}
              entry={entry}
              busy={busyAppKeys.has(entry.key)}
              folderScope={
                entry.ruleId ? folderScopesByRuleId[entry.ruleId] ?? null : null
              }
              onToggleVpn={handleToggleVpn}
              onToggleKillSwitch={handleToggleKillSwitch}
              onTogglePersistent={handleTogglePersistent}
              onToggleTcpOnly={handleToggleTcpOnly}
              onExpandToFolder={handleExpandToFolder}
              onNarrowToFile={handleNarrowToFile}
              onRemoveRule={handleRemoveRuleClick}
            />
          ))
        )}
      </div>
    </div>
  );
}
