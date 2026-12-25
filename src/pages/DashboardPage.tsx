import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ArrowDown,
  ArrowRight,
  ArrowUp,
  ArrowsClockwise,
  CaretDown,
  Check,
  Infinity as InfinityIcon,
  LockSimple,
} from "@phosphor-icons/react";
import { optionalModules } from "@modules/optional";
import { useApp, useTraffic } from "@/app/providers";
import { PowerControl } from "@/features/toggle-vpn/PowerControl";
import { larkApi } from "@/shared/api/tauri";
import type { AppRule, RunningProcessInfo } from "@/shared/api/types";
import {
  cn,
  formatBytes,
  formatError,
  formatLatency,
  formatProfileProtocol,
  formatSpeed,
  getAppTargetKey,
  getInitials,
  getLatencyTone,
} from "@/shared/lib/format";
import { Switch } from "@/shared/ui/Switch";
import { Tooltip } from "@/shared/ui/Tooltip";

const MAX_HOME_APPS = 6;

function LiveTrafficReadout() {
  const traffic = useTraffic();
  const totalSessionBytes = traffic.totalDownload + traffic.totalUpload;

  return (
    <div className="flex items-center gap-3.5 font-mono text-[12px] tabular-nums">
      <Tooltip content={`Получено за сессию: ${formatBytes(traffic.totalDownload)}`}>
        <span className="inline-flex items-center gap-1 text-[var(--text-primary)]">
          <ArrowDown
            weight="bold"
            className="h-3.5 w-3.5 text-[var(--accent)]"
          />
          <span className="font-medium">
            {formatSpeed(traffic.downBytesPerSec)}
          </span>
        </span>
      </Tooltip>

      <Tooltip content={`Отправлено за сессию: ${formatBytes(traffic.totalUpload)}`}>
        <span className="inline-flex items-center gap-1 text-[var(--text-secondary)]">
          <ArrowUp weight="bold" className="h-3.5 w-3.5 opacity-70" />
          <span>{formatSpeed(traffic.upBytesPerSec)}</span>
        </span>
      </Tooltip>

      <Tooltip content="Общий трафик за сессию">
        <span className="hidden text-[11px] text-[var(--text-muted)] sm:inline">
          {formatBytes(totalSessionBytes)}
        </span>
      </Tooltip>
    </div>
  );
}

function normalizePath(value: unknown): string {
  if (typeof value !== "string") return "";
  return value.trim().toLowerCase().replace(/\//g, "\\").replace(/\\+$/, "");
}

function ruleMatchesProcess(rule: AppRule, proc: RunningProcessInfo): boolean {
  const procPath = normalizePath(proc.executablePath);
  const { target } = rule;
  switch (target.kind) {
    case "exactPath":
      return Boolean(procPath) && procPath === normalizePath(target.path);
    case "pathPrefix": {
      const prefix = normalizePath(target.prefix);
      return (
        Boolean(procPath && prefix) &&
        (procPath === prefix || procPath.startsWith(`${prefix}\\`))
      );
    }
    case "wildcardPattern": {
      const pattern = normalizePath(target.pattern);
      if (!pattern || !procPath) return false;
      const escaped = pattern
        .replace(/[.+^${}()|[\]\\]/g, "\\$&")
        .replace(/\*/g, ".*")
        .replace(/\?/g, ".");
      try {
        return new RegExp(`^${escaped}$`, "i").test(procPath);
      } catch {
        return false;
      }
    }
    case "msixPackageFamily": {
      const procPfn = (proc.packageFamilyName ?? "").trim().toLowerCase();
      const msixTarget = target as unknown as {
        packageFamilyName?: string;
        package_family_name?: string;
        extraDataPrefixes?: string[];
        extra_data_prefixes?: string[];
      };
      const rulePfn = (
        msixTarget.packageFamilyName ??
        msixTarget.package_family_name ??
        ""
      )
        .trim()
        .toLowerCase();
      if (procPfn && rulePfn && procPfn === rulePfn) {
        return true;
      }
      const prefixes =
        msixTarget.extraDataPrefixes ?? msixTarget.extra_data_prefixes;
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

export function DashboardPage() {
  const {
    status,
    settings,
    profiles,
    appRules,
    loading,
    togglingVpn,
    vpnAction,
    applyingChanges,
    switchingProfileId,
    busyAppKeys,
    restartHintKeys,
    toggleVpn,
    switchProfile,
    updateSettings,
    saveAppRuleOptimistic,
    reportRunningProcesses,
    refreshStatus,
    setPage,
    notify,
  } = useApp();

  const [serverMenuOpen, setServerMenuOpen] = useState(false);
  const [ruDirectBusy, setRuDirectBusy] = useState(false);
  const [disablingSysProxy, setDisablingSysProxy] = useState(false);
  const [disablingUdpOffload, setDisablingUdpOffload] = useState(false);
  const [runningProcs, setRunningProcs] = useState<RunningProcessInfo[] | null>(
    null
  );
  const [serverFlashing, setServerFlashing] = useState(false);
  const [appsTickKey, setAppsTickKey] = useState(0);
  const [failedIcons, setFailedIcons] = useState<Set<string>>(() => new Set());
  const [showAllWarnings, setShowAllWarnings] = useState(false);

  const serverMenuRef = useRef<HTMLDivElement | null>(null);
  const serverFlashTimerRef = useRef<number | null>(null);
  const prevActiveAppsRef = useRef<number | null>(null);
  const procScanSeqRef = useRef(0);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (serverFlashTimerRef.current !== null) {
        window.clearTimeout(serverFlashTimerRef.current);
      }
    };
  }, []);

  const hasSavedApps = appRules.length > 0;

  const refreshRunningProcs = useCallback(() => {
    if (!hasSavedApps) return;
    const seq = ++procScanSeqRef.current;
    void larkApi
      .listRunningApps()
      .then((list) => {
        if (!mountedRef.current || seq !== procScanSeqRef.current) return;
        if (Array.isArray(list)) {
          setRunningProcs(list);
          reportRunningProcesses(list);
        }
      })
      .catch(() => {
        // Non-critical enrichment
      });
  }, [hasSavedApps, reportRunningProcesses]);

  // Silent background running-process scan on mount, VPN state transitions, and window focus
  useEffect(() => {
    refreshRunningProcs();
  }, [refreshRunningProcs, status.state]);

  useEffect(() => {
    if (!hasSavedApps) return;
    const onFocus = () => refreshRunningProcs();
    const onVisibility = () => {
      if (document.visibilityState === "visible") {
        refreshRunningProcs();
      }
    };
    window.addEventListener("focus", onFocus);
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      window.removeEventListener("focus", onFocus);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [hasSavedApps, refreshRunningProcs]);

  useEffect(() => {
    if (!serverMenuOpen) return;
    const onPointerDown = (e: MouseEvent) => {
      if (
        serverMenuRef.current &&
        !serverMenuRef.current.contains(e.target as Node)
      ) {
        setServerMenuOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setServerMenuOpen(false);
    };
    window.addEventListener("mousedown", onPointerDown);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("mousedown", onPointerDown);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [serverMenuOpen]);

  useEffect(() => {
    if (profiles.length === 0) setServerMenuOpen(false);
  }, [profiles.length]);

  const displayWarnings = useMemo(() => {
    const list = [...status.warnings];
    if (
      status.lastError &&
      (status.state === "error" || status.state === "degraded") &&
      !list.some((w) => w.detail === status.lastError)
    ) {
      list.unshift({
        code: status.state === "error" ? "RUNTIME_ERROR" : "RUNTIME_DEGRADED",
        title:
          status.state === "error"
            ? "Ошибка подключения"
            : "Соединение ограничено",
        detail: formatError(status.lastError),
        severity: status.state === "error" ? "error" : "warn",
      });
    }
    return list;
  }, [status.lastError, status.state, status.warnings]);

  const activeProfile = useMemo(() => {
    const primaryId = status.activeProfileId ?? settings.activeProfileId;
    if (primaryId) {
      const found = profiles.find((p) => p.id === primaryId);
      if (found) return found;
    }
    if (
      settings.activeProfileId &&
      settings.activeProfileId !== status.activeProfileId
    ) {
      return profiles.find((p) => p.id === settings.activeProfileId) ?? null;
    }
    return null;
  }, [profiles, settings.activeProfileId, status.activeProfileId]);

  const activeApps = useMemo(
    () => appRules.filter((r) => r.enabled),
    [appRules]
  );
  const activeAppsCount = activeApps.length;

  useEffect(() => {
    if (loading) {
      prevActiveAppsRef.current = activeAppsCount;
      return;
    }
    if (
      prevActiveAppsRef.current !== null &&
      prevActiveAppsRef.current !== activeAppsCount
    ) {
      setAppsTickKey((k) => k + 1);
    }
    prevActiveAppsRef.current = activeAppsCount;
  }, [activeAppsCount, loading]);

  // Show up to MAX_HOME_APPS pinned or active apps right on Dashboard
  const homeApps = useMemo(() => {
    const visible = appRules.filter((r) => r.enabled || r.killSwitch || r.pinned);
    const sorted = [...visible].sort((a, b) => {
      if (a.enabled !== b.enabled) return a.enabled ? -1 : 1;
      if (a.killSwitch !== b.killSwitch) return a.killSwitch ? -1 : 1;
      return (a.displayName || "").localeCompare(b.displayName || "", "ru", {
        sensitivity: "base",
      });
    });
    return sorted.slice(0, MAX_HOME_APPS).map((rule) => {
      const matched = runningProcs
        ? runningProcs.filter((p) => ruleMatchesProcess(rule, p))
        : [];
      const isRunning = runningProcs ? matched.length > 0 : true;
      const hasOpenSockets = matched.some((p) => p.hasActiveSockets);
      const iconDataUrl =
        rule.iconDataUrl ?? matched.find((p) => p.iconDataUrl)?.iconDataUrl ?? null;
      return {
        rule,
        isRunning,
        hasOpenSockets,
        iconDataUrl,
      };
    });
  }, [appRules, runningProcs]);

  const dashboardWidgets = useMemo(
    () => optionalModules.filter((m) => Boolean(m.DashboardWidget)),
    []
  );

  const handleToggleRuDirect = async (ruDirect: boolean) => {
    if (ruDirectBusy) return;
    setRuDirectBusy(true);
    try {
      await updateSettings({ ruDirect });
    } finally {
      setRuDirectBusy(false);
    }
  };

  const handleToggleHomeApp = useCallback(
    (rule: AppRule, next: boolean) => {
      const busyKey = getAppTargetKey(rule.target) || `rule:${rule.id}`;
      const updated: AppRule = next
        ? { ...rule, enabled: true, pinned: true }
        : {
            ...rule,
            enabled: false,
            killSwitch: false,
            killSwitchPersistent: false,
          };
      void saveAppRuleOptimistic(busyKey, updated);
    },
    [saveAppRuleOptimistic]
  );

  const handleSelectProfile = useCallback(
    async (profileId: string) => {
      await switchProfile(profileId);
      setServerFlashing(true);
      if (serverFlashTimerRef.current !== null) {
        window.clearTimeout(serverFlashTimerRef.current);
      }
      serverFlashTimerRef.current = window.setTimeout(() => {
        setServerFlashing(false);
        serverFlashTimerRef.current = null;
      }, 460);
    },
    [switchProfile]
  );

  const handleDisableSystemProxy = async () => {
    if (disablingSysProxy) return;
    setDisablingSysProxy(true);
    try {
      await larkApi.disableSystemProxy();
      await refreshStatus();
      notify("Системный прокси Windows отключён", "ok");
    } catch (err) {
      notify(formatError(err), "error");
    } finally {
      setDisablingSysProxy(false);
    }
  };

  const handleDisableUdpOffload = async () => {
    if (disablingUdpOffload) return;
    setDisablingUdpOffload(true);
    try {
      await larkApi.disableUdpOffload();
      await refreshStatus();
      notify("Windows UDP Offload (URO/USO) отключён", "ok");
    } catch (err) {
      notify(formatError(err), "error");
    } finally {
      setDisablingUdpOffload(false);
    }
  };

  const isConnected = status.state === "connected";
  const isDegraded = status.state === "degraded";
  const isDisconnecting = vpnAction === "disconnecting";
  const beamActive =
    !isDisconnecting && (isConnected || isDegraded) && activeAppsCount > 0;
  const beamColor = isDegraded ? "var(--status-warn)" : "var(--accent)";
  const railColor = beamActive
    ? isDegraded
      ? "color-mix(in srgb, var(--status-warn) 28%, transparent)"
      : "var(--accent-soft)"
    : "var(--border-strong)";

  const latencyTone = getLatencyTone(activeProfile?.latencyMs ?? null);
  const activeAppsPreview =
    activeAppsCount > 0
      ? activeApps
          .slice(0, 3)
          .map((a) => a.displayName)
          .join(", ") + (activeAppsCount > 3 ? ` +${activeAppsCount - 3}` : "")
      : "Выбрать приложения";

  return (
    <div className="flex h-full w-full overflow-y-auto px-6">
      <div className="mx-auto my-auto flex w-full max-w-[700px] flex-col gap-5 py-4">
      {/* 1. LIVE ROUTE FLOW: [Apps] --- [Lark Core] --- [Server] */}
      <section className="space-y-4">
        <div className="flex flex-col items-stretch gap-3 pb-5 sm:flex-row sm:items-center sm:gap-0">
          {/* Left Node: Active Per-App Tunnel Summary */}
          <button
            type="button"
            onClick={() => setPage("apps")}
            className="min-w-0 flex-1 rounded-xl border border-[var(--border)] bg-[var(--surface)] px-4 py-3.5 text-left transition-colors hover:border-[var(--border-strong)] hover:bg-[var(--surface-hover)] cursor-pointer"
          >
            <div className="flex items-center justify-between text-[11px] text-[var(--text-muted)]">
              <span>В туннеле</span>
              <span className="font-mono">Per-App</span>
            </div>
            <div
              key={appsTickKey}
              className={cn(
                "mt-1 inline-block text-[14.5px] font-medium tracking-tight text-[var(--text-primary)]",
                appsTickKey > 0 && "lark-tick-pop"
              )}
            >
              Приложений: {activeAppsCount}
            </div>
            <div className="mt-0.5 truncate text-[12px] text-[var(--text-secondary)]">
              {activeAppsPreview}
            </div>
          </button>

          {/* Left Connector Line (aligned pixel-center to button & card) */}
          <div className="hidden w-12 shrink-0 items-center justify-center px-1.5 sm:flex">
            <svg
              aria-hidden="true"
              className="h-4 w-full overflow-visible"
              viewBox="0 0 48 16"
              preserveAspectRatio="none"
            >
              <line
                x1="0"
                y1="8"
                x2="48"
                y2="8"
                stroke={railColor}
                strokeWidth="1.5"
                strokeDasharray={beamActive ? undefined : "3 5"}
              />
              {beamActive && (
                <line
                  x1="0"
                  y1="8"
                  x2="48"
                  y2="8"
                  stroke={beamColor}
                  strokeWidth="2.2"
                  strokeLinecap="round"
                  className="lark-beam-packet"
                />
              )}
            </svg>
          </div>

          {/* Center Node: Tactile Lark Core Button */}
          <PowerControl
            state={status.state}
            disabled={togglingVpn || switchingProfileId !== null}
            busyAction={vpnAction}
            lastError={status.lastError ? formatError(status.lastError) : null}
            onToggle={() => void toggleVpn()}
          />

          {/* Right Connector Line */}
          <div className="hidden w-12 shrink-0 items-center justify-center px-1.5 sm:flex">
            <svg
              aria-hidden="true"
              className="h-4 w-full overflow-visible"
              viewBox="0 0 48 16"
              preserveAspectRatio="none"
            >
              <line
                x1="0"
                y1="8"
                x2="48"
                y2="8"
                stroke={railColor}
                strokeWidth="1.5"
                strokeDasharray={beamActive ? undefined : "3 5"}
              />
              {beamActive && (
                <line
                  x1="0"
                  y1="8"
                  x2="48"
                  y2="8"
                  stroke={beamColor}
                  strokeWidth="2.2"
                  strokeLinecap="round"
                  className="lark-beam-packet-delayed"
                />
              )}
            </svg>
          </div>

          {/* Right Node: Active Server Picker */}
          <div ref={serverMenuRef} className="relative min-w-0 flex-1">
            <button
              type="button"
              onClick={() => {
                if (profiles.length === 0) {
                  setPage("servers");
                  return;
                }
                setServerMenuOpen((prev) => !prev);
              }}
              className={cn(
                "w-full rounded-xl border border-[var(--border)] bg-[var(--surface)] px-4 py-3.5 text-left transition-colors hover:border-[var(--border-strong)] hover:bg-[var(--surface-hover)] cursor-pointer",
                serverFlashing && "lark-node-flash"
              )}
            >
              <div className="flex items-center justify-between text-[11px]">
                <span className="inline-flex items-center gap-1 text-[var(--text-muted)]">
                  <span>{profiles.length > 0 ? "Сервер" : "Серверы"}</span>
                  {profiles.length > 0 && (
                    <CaretDown
                      weight="bold"
                      className={cn(
                        "h-3 w-3 transition-transform duration-150",
                        serverMenuOpen && "rotate-180"
                      )}
                    />
                  )}
                </span>

                {activeProfile && (
                  <span
                    className={cn(
                      "font-mono tabular-nums",
                      latencyTone === "ok" && "text-[var(--status-ok)]",
                      latencyTone === "warn" && "text-[var(--status-warn)]",
                      latencyTone === "danger" && "text-[var(--status-danger)]",
                      latencyTone === "neutral" && "text-[var(--text-muted)]"
                    )}
                  >
                    {formatLatency(activeProfile.latencyMs)}
                  </span>
                )}
              </div>

              <div className="mt-1 truncate text-[14.5px] font-medium tracking-tight text-[var(--text-primary)]">
                {activeProfile ? activeProfile.name : "Выбрать сервер"}
              </div>
              <div className="mt-0.5 truncate font-mono text-[11.5px] text-[var(--text-secondary)]">
                {activeProfile
                  ? formatProfileProtocol(activeProfile)
                  : "Импортировать профиль"}
              </div>
            </button>

            {serverMenuOpen && profiles.length > 0 && (
              <div className="animate-lark-pop absolute right-0 left-0 z-30 mt-1.5 max-h-[240px] overflow-y-auto rounded-xl border border-[var(--border-strong)] bg-[var(--surface)] p-1 shadow-2xl">
                {profiles.map((prof) => {
                  const isSelected = prof.id === activeProfile?.id;
                  const pTone = getLatencyTone(prof.latencyMs);
                  return (
                    <button
                      key={prof.id}
                      type="button"
                      disabled={switchingProfileId !== null || togglingVpn}
                      onClick={() => {
                        if (switchingProfileId !== null || togglingVpn) return;
                        setServerMenuOpen(false);
                        if (!isSelected) {
                          void handleSelectProfile(prof.id);
                        }
                      }}
                      className={cn(
                        "flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-2 text-left transition-colors cursor-pointer disabled:opacity-50 disabled:pointer-events-none",
                        isSelected
                          ? "bg-[var(--surface-hover)] text-[var(--text-primary)]"
                          : "text-[var(--text-secondary)] hover:bg-[var(--surface-hover)]/70 hover:text-[var(--text-primary)]"
                      )}
                    >
                      <div className="flex min-w-0 items-center gap-2">
                        <Check
                          weight="bold"
                          className={cn(
                            "h-3.5 w-3.5 shrink-0",
                            isSelected
                              ? "text-[var(--accent)] opacity-100"
                              : "opacity-0"
                          )}
                        />
                        <span className="truncate text-[12.5px] font-medium">
                          {prof.name}
                        </span>
                      </div>
                      <span
                        className={cn(
                          "shrink-0 font-mono text-[11px] tabular-nums",
                          pTone === "ok" && "text-[var(--status-ok)]",
                          pTone === "warn" && "text-[var(--status-warn)]",
                          pTone === "danger" && "text-[var(--status-danger)]",
                          pTone === "neutral" && "text-[var(--text-muted)]"
                        )}
                      >
                        {formatLatency(prof.latencyMs)}
                      </span>
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        </div>

        {/* 2. CONTEXTUAL INLINE ALERT BAR (only when warnings / errors exist) */}
        {displayWarnings.length > 0 && (
          <div className="space-y-1.5">
            {(showAllWarnings ? displayWarnings : displayWarnings.slice(0, 2)).map(
              (w, idx) => {
                const isErr = w.severity === "error";
                const detailText = formatError(w.detail);
                return (
                  <div
                    key={`${w.code}-${w.title}-${idx}`}
                    className={cn(
                      "animate-lark-pop flex flex-wrap items-center justify-between gap-2 rounded-xl border px-3.5 py-2 text-[12px]",
                      isErr
                        ? "border-[var(--status-danger)]/35 bg-[var(--status-danger)]/8 text-[var(--status-danger)]"
                        : "border-[var(--status-warn)]/35 bg-[var(--status-warn)]/8 text-[var(--text-primary)]"
                    )}
                  >
                    <Tooltip content={detailText} className="min-w-0 flex-1">
                      <div className="flex min-w-0 items-start gap-2">
                        <span
                          className={cn(
                            "mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full",
                            isErr
                              ? "bg-[var(--status-danger)]"
                              : "bg-[var(--status-warn)]"
                          )}
                        />
                        <span className="min-w-0 break-words leading-snug">
                          <span className="font-medium">{w.title}:</span>{" "}
                          <span
                            className={
                              isErr
                                ? "opacity-90"
                                : "text-[var(--text-secondary)]"
                            }
                          >
                            {detailText}
                          </span>
                        </span>
                      </div>
                    </Tooltip>

                    {w.code === "WINDOWS_SYSTEM_PROXY_ACTIVE" && (
                      <button
                        type="button"
                        disabled={disablingSysProxy}
                        onClick={() => void handleDisableSystemProxy()}
                        className="shrink-0 rounded-lg border border-[var(--border-strong)] bg-[var(--surface-hover)] px-2.5 py-1 text-[11px] font-medium text-[var(--text-primary)] transition-colors hover:bg-[var(--border-strong)]/40 disabled:opacity-50 cursor-pointer"
                      >
                        {disablingSysProxy
                          ? "Отключение…"
                          : "Отключить системный прокси"}
                      </button>
                    )}

                    {w.code === "WINDOWS_UDP_OFFLOAD_ENABLED" && (
                      <button
                        type="button"
                        disabled={disablingUdpOffload}
                        onClick={() => void handleDisableUdpOffload()}
                        className="shrink-0 rounded-lg border border-[var(--border-strong)] bg-[var(--surface-hover)] px-2.5 py-1 text-[11px] font-medium text-[var(--text-primary)] transition-colors hover:bg-[var(--border-strong)]/40 disabled:opacity-50 cursor-pointer"
                      >
                        {disablingUdpOffload
                          ? "Отключение…"
                          : "Отключить UDP Offload (URO/USO)"}
                      </button>
                    )}
                  </div>
                );
              }
            )}

            {displayWarnings.length > 2 && (
              <div className="flex justify-end">
                <button
                  type="button"
                  onClick={() => setShowAllWarnings((v) => !v)}
                  className="text-[11px] font-medium text-[var(--text-secondary)] transition-colors hover:text-[var(--text-primary)] cursor-pointer"
                >
                  {showAllWarnings
                    ? "Свернуть предупреждения"
                    : `Ещё предупреждений: +${displayWarnings.length - 2}`}
                </button>
              </div>
            )}
          </div>
        )}

        {/* 3. ROUTING & TELEMETRY HAIRLINE STRIP (RU -> Direct anchored left, Speed right) */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-y border-[var(--border)] py-2.5 text-[12px]">
          <div className="flex flex-wrap items-center gap-4">
            <Tooltip content="Авто-обход: .ru, .рф, .su, geosite:ru и geoip:RU идут напрямую (кроме приложений с Kill-Switch)">
              <div className="flex items-center gap-2.5">
                <span className="inline-flex items-center gap-1 text-[var(--text-secondary)]">
                  <span>RU</span>
                  <ArrowRight weight="bold" className="h-3 w-3 opacity-70" />
                  <span>Direct</span>
                </span>
                <Switch
                  checked={settings.ruDirect}
                  disabled={ruDirectBusy}
                  onChange={(ruDirect) => void handleToggleRuDirect(ruDirect)}
                  size="md"
                  tone="accent"
                  ariaLabel="RU Direct"
                />
              </div>
            </Tooltip>

            {/* Optional feature module widgets */}
            {dashboardWidgets.map((mod) =>
              mod.DashboardWidget ? <mod.DashboardWidget key={mod.id} /> : null
            )}

            {status.killSwitchActive &&
              !homeApps.some((a) => a.rule.killSwitch) && (
                <button
                  type="button"
                  onClick={() => setPage("apps")}
                  className="inline-flex h-[20px] items-center gap-1 rounded-md border border-[var(--border)] bg-[var(--surface-hover)] px-1.5 text-[10px] font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
                >
                  <LockSimple weight="duotone" className="h-3 w-3" />
                  <span className="font-mono leading-none">Kill-Switch</span>
                </button>
              )}

            {(ruDirectBusy || applyingChanges) && (
              <span className="text-[11px] text-[var(--status-warn)]">Применение…</span>
            )}
          </div>

          <LiveTrafficReadout />
        </div>
      </section>

      {/* 4. QUICK PINNED APPS LIST RIGHT ON HOME */}
      <section className="space-y-2.5">
        <div className="flex items-center justify-between px-0.5 text-[12px]">
          <span className="font-medium text-[var(--text-secondary)]">
            Закреплённые приложения
          </span>
          <button
            type="button"
            onClick={() => setPage("apps")}
            className="group inline-flex items-center gap-1 text-[var(--accent)] opacity-85 transition-opacity hover:opacity-100 cursor-pointer"
          >
            <span>Все процессы</span>
            <ArrowRight
              weight="bold"
              className="h-3.5 w-3.5 transition-transform duration-150 group-hover:translate-x-0.5"
            />
          </button>
        </div>

        {homeApps.length === 0 ? (
          <div className="flex items-center justify-between gap-3 rounded-xl border border-dashed border-[var(--border)] bg-[var(--surface)] px-4 py-4 text-[12px]">
            <span className="text-[var(--text-secondary)]">
              Выберите приложения, которые должны идти через VPN
            </span>
            <button
              type="button"
              onClick={() => setPage("apps")}
              className="shrink-0 rounded-lg bg-[var(--accent)] px-3 py-1.5 text-[12px] font-medium text-[var(--accent-fg)] transition-all hover:brightness-110 cursor-pointer"
            >
              Выбрать приложения
            </button>
          </div>
        ) : (
          <div className="divide-y divide-[var(--border)] rounded-xl border border-[var(--border)] bg-[var(--surface)]">
            {homeApps.map(({ rule, isRunning, hasOpenSockets, iconDataUrl }) => {
              const busyKey = getAppTargetKey(rule.target) || `rule:${rule.id}`;
              const busy = busyAppKeys.has(busyKey);
              const showSockets =
                (isConnected || isDegraded) &&
                restartHintKeys.has(busyKey) &&
                isRunning &&
                hasOpenSockets &&
                rule.enabled;
              const iconOk = Boolean(iconDataUrl) && !failedIcons.has(rule.id);

              return (
                <div
                  key={rule.id}
                  className={cn(
                    "flex items-center justify-between gap-2 px-3.5 py-2.5 text-[12.5px] transition-colors hover:bg-[var(--surface-hover)] first:rounded-t-xl last:rounded-b-xl",
                    !isRunning && "opacity-75"
                  )}
                >
                  <div className="flex min-w-0 items-center gap-2.5">
                    {iconOk && iconDataUrl ? (
                      <img
                        src={iconDataUrl}
                        alt=""
                        loading="lazy"
                        decoding="async"
                        draggable={false}
                        onError={() =>
                          setFailedIcons((prev) => new Set(prev).add(rule.id))
                        }
                        className="h-6 w-6 shrink-0 rounded-md object-contain"
                      />
                    ) : (
                      <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-md border border-[var(--border)] bg-[var(--surface-hover)] text-[10.5px] font-medium text-[var(--text-secondary)]">
                        {getInitials(rule.displayName)}
                      </span>
                    )}

                    <span
                      className={cn(
                        "truncate transition-colors duration-150",
                        rule.enabled
                          ? "font-medium text-[var(--text-primary)]"
                          : "text-[var(--text-secondary)]"
                      )}
                    >
                      {rule.displayName}
                    </span>

                    {showSockets && (
                      <Tooltip
                        content={`Есть открытые соединения — перезапустите ${rule.displayName}, чтобы перевести их в VPN`}
                      >
                        <ArrowsClockwise
                          weight="bold"
                          className="h-3.5 w-3.5 shrink-0 text-[var(--status-warn)]"
                        />
                      </Tooltip>
                    )}

                    {runningProcs !== null && !isRunning && (
                      <span className="shrink-0 text-[11px] text-[var(--text-muted)]">
                        не запущен
                      </span>
                    )}
                  </div>

                  <div className="flex shrink-0 items-center gap-1.5">
                    {rule.enabled && rule.tcpOnly && (
                      <Tooltip content="Только TCP — UDP/QUIC для приложения заблокирован">
                        <span className="inline-flex h-[20px] items-center justify-center rounded-md border border-[var(--border)] bg-[var(--surface-hover)] px-1.5 text-[var(--text-secondary)]">
                          <span
                            className="font-mono block text-[10px] font-medium"
                            style={{ lineHeight: 1, paddingTop: "1px" }}
                          >
                            TCP
                          </span>
                        </span>
                      </Tooltip>
                    )}

                    {rule.killSwitch && (
                      <Tooltip
                        content={
                          rule.killSwitchPersistent
                            ? "Persistent Kill-Switch: прямой выход заблокирован даже при закрытом Lark"
                            : "Kill-Switch активен: прямой выход в сеть заблокирован"
                        }
                      >
                        <span className="inline-flex h-[20px] items-center justify-center gap-1 rounded-md border border-[var(--border)] bg-[var(--surface-hover)] px-1.5 text-[var(--text-secondary)]">
                          <LockSimple
                            weight="duotone"
                            className="h-[11px] w-[11px] shrink-0"
                          />
                          <span
                            className="font-mono block text-[10px] font-medium"
                            style={{ lineHeight: 1, paddingTop: "1px" }}
                          >
                            Kill-Switch
                          </span>
                          {rule.killSwitchPersistent && (
                            <InfinityIcon
                              weight="bold"
                              className="h-3 w-3 shrink-0 opacity-85"
                            />
                          )}
                        </span>
                      </Tooltip>
                    )}

                    <Switch
                      checked={rule.enabled}
                      disabled={busy}
                      onChange={(next) => void handleToggleHomeApp(rule, next)}
                      size="md"
                      tone="accent"
                      ariaLabel={`VPN для ${rule.displayName}`}
                      className="ml-0.5"
                    />
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>
      </div>
    </div>
  );
}
