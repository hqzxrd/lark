import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import {
  larkApi,
  subscribeApplying,
  subscribeComponentProgress,
  subscribeConnections,
  subscribeLatencies,
  subscribeStatus,
  subscribeTraffic,
} from "@/shared/api/tauri";
import type {
  AppRule,
  AppSettings,
  ComponentProgressEvent,
  EnrichedConnection,
  NetworkRule,
  Profile,
  RuntimeStatus,
  ServiceStatus,
  ThemeMode,
  TrafficSample,
} from "@/shared/api/types";
import { cn, formatError } from "@/shared/lib/format";

export type PageId =
  | "dashboard"
  | "apps"
  | "servers"
  | "rules"
  | "connections"
  | "settings";

export type ToastTone = "info" | "ok" | "error";
export type ManagedComponentId = "mihomo" | "proxifyre" | "geodb";
export type ServiceActionKind = "install" | "uninstall" | null;

interface ToastItem {
  id: number;
  message: string;
  tone: ToastTone;
}

const DEFAULT_STATUS: RuntimeStatus = {
  state: "disconnected",
  activeProfileId: null,
  activeProfileName: null,
  activeProtocol: null,
  mihomoVersion: null,
  mihomoRunning: false,
  interceptorActive: false,
  proxifyreVersion: null,
  serviceConnected: false,
  killSwitchActive: false,
  standardPort: 10808,
  strictPort: 10809,
  portableDir: "",
  portableWritable: true,
  warnings: [],
  lastError: null,
};

const DEFAULT_SETTINGS: AppSettings = {
  ruDirect: true,
  activeProfileId: null,
  standardPort: 10808,
  strictPort: 10809,
  mihomoPath: null,
  proxifyreDir: null,
  ipv6Policy: "rejectWhenUnsupported",
  blockQuic: true,
  minimizeToTray: true,
  autostart: false,
  theme: "system",
  logLevel: "info",
};

const DEFAULT_TRAFFIC: TrafficSample = {
  upBytesPerSec: 0,
  downBytesPerSec: 0,
  totalUpload: 0,
  totalDownload: 0,
};

function normalizeStatus(raw: RuntimeStatus | null | undefined): RuntimeStatus {
  if (!raw || typeof raw !== "object") return DEFAULT_STATUS;
  return {
    ...DEFAULT_STATUS,
    ...raw,
    warnings: Array.isArray(raw.warnings) ? raw.warnings : [],
  };
}

function normalizeSettings(raw: AppSettings | null | undefined): AppSettings {
  if (!raw || typeof raw !== "object") return DEFAULT_SETTINGS;
  return { ...DEFAULT_SETTINGS, ...raw };
}

function normalizeTraffic(raw: TrafficSample | null | undefined): TrafficSample {
  if (!raw || typeof raw !== "object") return DEFAULT_TRAFFIC;
  return {
    upBytesPerSec: Number.isFinite(raw.upBytesPerSec) ? raw.upBytesPerSec : 0,
    downBytesPerSec: Number.isFinite(raw.downBytesPerSec) ? raw.downBytesPerSec : 0,
    totalUpload: Number.isFinite(raw.totalUpload) ? raw.totalUpload : 0,
    totalDownload: Number.isFinite(raw.totalDownload) ? raw.totalDownload : 0,
  };
}

function ensureArray<T>(raw: T[] | null | undefined): T[] {
  return Array.isArray(raw) ? raw : [];
}

interface AppContextValue {
  page: PageId;
  setPage: (page: PageId) => void;
  status: RuntimeStatus;
  settings: AppSettings;
  profiles: Profile[];
  appRules: AppRule[];
  networkRules: NetworkRule[];
  serviceStatus: ServiceStatus | null;
  loading: boolean;
  togglingVpn: boolean;
  vpnAction: "connecting" | "disconnecting" | null;
  applyingChanges: boolean;
  switchingProfileId: string | null;
  busyAppKeys: Set<string>;
  updatingComponent: ManagedComponentId | null;
  componentProgress: ComponentProgressEvent | null;
  serviceAction: ServiceActionKind;
  toggleVpn: () => Promise<void>;
  switchProfile: (profileId: string) => Promise<void>;
  updateSettings: (patch: Partial<AppSettings>) => Promise<void>;
  saveAppRuleOptimistic: (busyKey: string, rule: AppRule) => Promise<void>;
  deleteAppRuleOptimistic: (busyKey: string, ruleId: string) => Promise<void>;
  runComponentUpdate: (component: ManagedComponentId) => Promise<boolean>;
  runServiceAction: (install: boolean) => Promise<void>;
  setAppRulesOptimistic: (updater: (prev: AppRule[]) => AppRule[]) => void;
  setNetworkRulesOptimistic: (updater: (prev: NetworkRule[]) => NetworkRule[]) => void;
  refreshStatus: () => Promise<void>;
  refreshProfiles: () => Promise<void>;
  refreshAppRules: () => Promise<void>;
  refreshNetworkRules: () => Promise<void>;
  refreshConnections: () => Promise<void>;
  refreshServiceStatus: () => Promise<void>;
  notify: (message: string, tone?: ToastTone) => void;
}

const AppContext = createContext<AppContextValue | null>(null);
const TrafficContext = createContext<TrafficSample>(DEFAULT_TRAFFIC);
const ConnectionsContext = createContext<EnrichedConnection[]>([]);
const ConnectionsCountContext = createContext<number>(0);

function applyThemeToDocument(theme: ThemeMode) {
  const root = document.documentElement;
  const prefersDark =
    typeof window !== "undefined" &&
    window.matchMedia("(prefers-color-scheme: dark)").matches;
  const resolved: "dark" | "light" =
    theme === "system" ? (prefersDark ? "dark" : "light") : theme;

  root.dataset.theme = resolved;
  root.classList.toggle("dark", resolved === "dark");
}

export function AppProvider({ children }: { children: ReactNode }) {
  const [page, setPage] = useState<PageId>("dashboard");
  const [status, setStatus] = useState<RuntimeStatus>(DEFAULT_STATUS);
  const [traffic, setTraffic] = useState<TrafficSample>(DEFAULT_TRAFFIC);
  const [settings, setSettings] = useState<AppSettings>(DEFAULT_SETTINGS);
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [appRules, setAppRules] = useState<AppRule[]>([]);
  const [networkRules, setNetworkRules] = useState<NetworkRule[]>([]);
  const [connections, setConnections] = useState<EnrichedConnection[]>([]);
  const [serviceStatus, setServiceStatus] = useState<ServiceStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [vpnAction, setVpnAction] = useState<"connecting" | "disconnecting" | null>(
    null
  );
  const [applyingChanges, setApplyingChanges] = useState(false);
  const togglingVpn = vpnAction !== null;
  const [switchingProfileId, setSwitchingProfileId] = useState<string | null>(
    null
  );
  const [busyAppKeys, setBusyAppKeys] = useState<Set<string>>(() => new Set());
  const [updatingComponent, setUpdatingComponent] =
    useState<ManagedComponentId | null>(null);
  const [componentProgress, setComponentProgress] =
    useState<ComponentProgressEvent | null>(null);
  const [serviceAction, setServiceAction] = useState<ServiceActionKind>(null);
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  const toastSeq = useRef(0);
  const toastTimersRef = useRef<Set<number>>(new Set());
  const statusRef = useRef(status);
  statusRef.current = status;
  const settingsRef = useRef(settings);
  settingsRef.current = settings;
  const profilesRef = useRef(profiles);
  profilesRef.current = profiles;
  const appRulesRef = useRef(appRules);
  appRulesRef.current = appRules;
  const togglingVpnRef = useRef(false);
  const switchingProfileRef = useRef(false);
  const busyAppKeysRef = useRef<Set<string>>(new Set());
  const updatingComponentRef = useRef(false);
  const serviceActionRef = useRef(false);
  const settingsQueueRef = useRef<Promise<void>>(Promise.resolve());
  const liveStatusSeenRef = useRef(false);
  const liveConnectionsSeenRef = useRef(false);
  const dirtyProfilesRef = useRef(false);
  const dirtyAppRulesRef = useRef(false);
  const dirtyNetworkRulesRef = useRef(false);
  const dirtySettingsRef = useRef(false);
  const latencyUpdatedAtRef = useRef<Map<string, number>>(new Map());
  const lastServersSweepRef = useRef(0);

  const commitStatus = useCallback((raw: RuntimeStatus) => {
    const normalized = normalizeStatus(raw);
    statusRef.current = normalized;
    setStatus(normalized);
    setSettings((prev) => {
      if (prev.activeProfileId === normalized.activeProfileId) return prev;
      const synced = { ...prev, activeProfileId: normalized.activeProfileId };
      settingsRef.current = synced;
      return synced;
    });
    if (normalized.state === "disconnected" || normalized.state === "error") {
      setTraffic((prev) =>
        prev.upBytesPerSec === 0 && prev.downBytesPerSec === 0
          ? prev
          : { ...prev, upBytesPerSec: 0, downBytesPerSec: 0 }
      );
    }
  }, []);

  const notify = useCallback((message: string, tone: ToastTone = "info") => {
    const id = ++toastSeq.current;
    setToasts((prev) => [...prev.slice(-2), { id, message, tone }]);
    const timer = window.setTimeout(() => {
      toastTimersRef.current.delete(timer);
      setToasts((prev) => prev.filter((item) => item.id !== id));
    }, 3200);
    toastTimersRef.current.add(timer);
  }, []);

  useEffect(() => {
    const timers = toastTimersRef.current;
    return () => {
      timers.forEach((timer) => window.clearTimeout(timer));
      timers.clear();
    };
  }, []);

  useEffect(() => {
    applyThemeToDocument(settings.theme);
    if (settings.theme !== "system") return;
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const listener = () => applyThemeToDocument("system");
    media.addEventListener("change", listener);
    return () => media.removeEventListener("change", listener);
  }, [settings.theme]);

  const refreshStatus = useCallback(async () => {
    const next = await larkApi.getStatus();
    commitStatus(next);
  }, [commitStatus]);

  const refreshProfiles = useCallback(async () => {
    dirtyProfilesRef.current = true;
    const list = await larkApi.listProfiles();
    setProfiles(ensureArray(list));
  }, []);

  const refreshAppRules = useCallback(async () => {
    dirtyAppRulesRef.current = true;
    const list = await larkApi.listAppRules();
    const arr = ensureArray(list);
    appRulesRef.current = arr;
    setAppRules(arr);
  }, []);

  const setAppRulesOptimistic = useCallback(
    (updater: (prev: AppRule[]) => AppRule[]) => {
      dirtyAppRulesRef.current = true;
      setAppRules((prev) => {
        const next = updater(prev);
        appRulesRef.current = next;
        return next;
      });
    },
    []
  );

  const refreshNetworkRules = useCallback(async () => {
    dirtyNetworkRulesRef.current = true;
    const list = await larkApi.listNetworkRules();
    setNetworkRules(ensureArray(list));
  }, []);

  const setNetworkRulesOptimistic = useCallback(
    (updater: (prev: NetworkRule[]) => NetworkRule[]) => {
      dirtyNetworkRulesRef.current = true;
      setNetworkRules((prev) => updater(prev));
    },
    []
  );

  const refreshConnections = useCallback(async () => {
    const list = await larkApi.listConnections();
    setConnections(ensureArray(list));
  }, []);

  const refreshServiceStatus = useCallback(async () => {
    const next = await larkApi.getServiceStatus();
    setServiceStatus(next ?? null);
  }, []);

  // Independent slice hydration so slow calls never block or clobber live updates
  useEffect(() => {
    let active = true;
    let remaining = 7;
    const doneOne = () => {
      remaining -= 1;
      if (active && remaining <= 0) setLoading(false);
    };

    larkApi
      .getSettings()
      .then((cfg) => {
        if (!active || dirtySettingsRef.current) return;
        const normalized = normalizeSettings(cfg);
        // Preserve authoritative activeProfileId if a live status event already arrived
        if (liveStatusSeenRef.current) {
          normalized.activeProfileId = statusRef.current.activeProfileId;
        }
        settingsRef.current = normalized;
        setSettings(normalized);
      })
      .catch(() => {})
      .finally(doneOne);

    larkApi
      .getStatus()
      .then((st) => {
        if (active && !liveStatusSeenRef.current) {
          commitStatus(st);
        }
      })
      .catch(() => {})
      .finally(doneOne);

    larkApi
      .listProfiles()
      .then((prof) => {
        if (!active || dirtyProfilesRef.current) return;
        const list = ensureArray(prof);
        setProfiles((prev) => {
          // Preserve any live latencies already received during startup
          if (prev.length === 0) return list;
          const byId = new Map(prev.map((p) => [p.id, p]));
          return list.map((p) => {
            const existing = byId.get(p.id);
            return existing && latencyUpdatedAtRef.current.has(p.id)
              ? { ...p, latencyMs: existing.latencyMs }
              : p;
          });
        });
      })
      .catch(() => {})
      .finally(doneOne);

    larkApi
      .listAppRules()
      .then((apps) => {
        if (!active || dirtyAppRulesRef.current) return;
        const list = ensureArray(apps);
        appRulesRef.current = list;
        setAppRules(list);
      })
      .catch(() => {})
      .finally(doneOne);

    larkApi
      .listNetworkRules()
      .then((rules) => {
        if (!active || dirtyNetworkRulesRef.current) return;
        setNetworkRules(ensureArray(rules));
      })
      .catch(() => {})
      .finally(doneOne);

    larkApi
      .listConnections()
      .then((conns) => {
        if (active && !liveConnectionsSeenRef.current) {
          setConnections(ensureArray(conns));
        }
      })
      .catch(() => {})
      .finally(doneOne);

    larkApi
      .getServiceStatus()
      .then((svc) => {
        if (active) setServiceStatus(svc ?? null);
      })
      .catch(() => {})
      .finally(doneOne);

    return () => {
      active = false;
    };
  }, [commitStatus]);

  // Live Tauri event listeners (including persistent component download progress)
  useEffect(() => {
    let disposed = false;
    const unlisteners: Array<() => void> = [];

    const bind = async () => {
      const results = await Promise.allSettled([
        subscribeStatus((next) => {
          if (!disposed) {
            liveStatusSeenRef.current = true;
            commitStatus(next);
          }
        }),
        subscribeTraffic((sample) => {
          if (!disposed) setTraffic(normalizeTraffic(sample));
        }),
        subscribeConnections((list) => {
          if (!disposed) {
            liveConnectionsSeenRef.current = true;
            setConnections(ensureArray(list));
          }
        }),
        subscribeApplying((applying) => {
          if (!disposed) setApplyingChanges(applying);
        }),
        subscribeComponentProgress((ev) => {
          if (!disposed) setComponentProgress(ev);
        }),
        subscribeLatencies((updates) => {
          if (disposed) return;
          const now = Date.now();
          for (const id of Object.keys(updates)) {
            latencyUpdatedAtRef.current.set(id, now);
          }
          setProfiles((prev) => {
            let changed = false;
            const next = prev.map((prof) => {
              if (!Object.prototype.hasOwnProperty.call(updates, prof.id)) {
                return prof;
              }
              const raw = updates[prof.id];
              const latencyMs =
                typeof raw === "number" && Number.isFinite(raw) ? raw : null;
              if (prof.latencyMs === latencyMs) return prof;
              changed = true;
              return { ...prof, latencyMs };
            });
            return changed ? next : prev;
          });
        }),
      ]);

      for (const res of results) {
        if (res.status === "fulfilled") {
          if (disposed) {
            res.value();
          } else {
            unlisteners.push(res.value);
          }
        }
      }
    };

    void bind();

    return () => {
      disposed = true;
      unlisteners.forEach((fn) => fn());
    };
  }, [commitStatus]);

  // Automatically refresh stale server latencies when opening the Servers tab while connected.
  useEffect(() => {
    if (page !== "servers") return;
    if (status.state !== "connected" && status.state !== "degraded") return;
    const currentProfiles = profilesRef.current;
    if (currentProfiles.length === 0) return;
    const now = Date.now();
    if (now - lastServersSweepRef.current < 30_000) return;
    const hasStale = currentProfiles.some(
      (p) => now - (latencyUpdatedAtRef.current.get(p.id) ?? 0) >= 30_000
    );
    if (!hasStale) return;
    lastServersSweepRef.current = now;
    void larkApi.testAllDelays().catch(() => {
      // Silent background auto-ping
    });
  }, [page, status.state, profiles.length]);

  useEffect(() => {
    if (loading || vpnAction !== null || status.state === "connecting") return;
    void refreshServiceStatus().catch(() => {
      // Non-critical background sync
    });
  }, [
    loading,
    vpnAction,
    status.state,
    status.serviceConnected,
    status.interceptorActive,
    status.killSwitchActive,
    refreshServiceStatus,
  ]);

  const toggleVpn = useCallback(async () => {
    if (
      togglingVpnRef.current ||
      switchingProfileRef.current ||
      statusRef.current.state === "connecting"
    ) {
      return;
    }
    const shouldDisconnect =
      statusRef.current.state === "connected" ||
      statusRef.current.state === "degraded";
    togglingVpnRef.current = true;
    setVpnAction(shouldDisconnect ? "disconnecting" : "connecting");
    try {
      const next = shouldDisconnect
        ? await larkApi.disconnectVpn()
        : await larkApi.connectVpn();
      commitStatus(next);
    } catch (err) {
      notify(formatError(err), "error");
      try {
        commitStatus(await larkApi.getStatus());
      } catch {
        // Ignore secondary refresh error
      }
    } finally {
      togglingVpnRef.current = false;
      setVpnAction(null);
    }
  }, [commitStatus, notify]);

  const switchProfile = useCallback(
    async (profileId: string) => {
      if (switchingProfileRef.current || togglingVpnRef.current) return;
      switchingProfileRef.current = true;
      setSwitchingProfileId(profileId);
      try {
        const next = await larkApi.switchProfile(profileId);
        commitStatus(next);
      } catch (err) {
        notify(formatError(err), "error");
        try {
          commitStatus(await larkApi.getStatus());
        } catch {
          // Ignore refresh error
        }
      } finally {
        switchingProfileRef.current = false;
        setSwitchingProfileId(null);
      }
    },
    [commitStatus, notify]
  );

  const updateSettings = useCallback(
    async (patch: Partial<AppSettings>) => {
      dirtySettingsRef.current = true;
      const run = settingsQueueRef.current.then(async () => {
        const optimistic: AppSettings = { ...settingsRef.current, ...patch };
        settingsRef.current = optimistic;
        setSettings(optimistic);
        try {
          const saved = normalizeSettings(
            await larkApi.updateSettings(optimistic)
          );
          settingsRef.current = saved;
          setSettings(saved);
        } catch (err) {
          notify(formatError(err), "error");
          try {
            const restored = normalizeSettings(await larkApi.getSettings());
            settingsRef.current = restored;
            setSettings(restored);
          } catch {
            // Ignore rollback error
          }
        }
      });
      settingsQueueRef.current = run.catch(() => {});
      await run;
    },
    [notify]
  );

  // Shared per-rule busy lock so Dashboard & AppsPage never race on the same rule
  const saveAppRuleOptimistic = useCallback(
    async (busyKey: string, rule: AppRule) => {
      if (busyAppKeysRef.current.has(busyKey)) return;
      busyAppKeysRef.current.add(busyKey);
      setBusyAppKeys((prev) => new Set(prev).add(busyKey));

      const prevSnapshot =
        appRulesRef.current.find((r) => r.id === rule.id) ?? null;

      setAppRulesOptimistic((prev) => {
        const idx = prev.findIndex((r) => r.id === rule.id);
        if (idx >= 0) {
          const next = [...prev];
          next[idx] = rule;
          return next;
        }
        return [...prev, rule];
      });

      try {
        const saved = await larkApi.saveAppRule(rule);
        setAppRulesOptimistic((prev) => {
          const idx = prev.findIndex(
            (r) => r.id === saved.id || r.id === rule.id
          );
          if (idx >= 0) {
            const next = [...prev];
            next[idx] = saved;
            return next;
          }
          return [...prev, saved];
        });
      } catch (err) {
        // Roll back only this rule without clobbering concurrent optimistic edits on other apps
        setAppRulesOptimistic((prev) => {
          if (prevSnapshot) {
            return prev.map((r) => (r.id === rule.id ? prevSnapshot : r));
          }
          return prev.filter((r) => r.id !== rule.id);
        });
        void refreshStatus().catch(() => {});
        notify(formatError(err), "error");
      } finally {
        busyAppKeysRef.current.delete(busyKey);
        setBusyAppKeys((prev) => {
          const next = new Set(prev);
          next.delete(busyKey);
          return next;
        });
      }
    },
    [notify, refreshStatus, setAppRulesOptimistic]
  );

  const deleteAppRuleOptimistic = useCallback(
    async (busyKey: string, ruleId: string) => {
      if (busyAppKeysRef.current.has(busyKey)) return;
      busyAppKeysRef.current.add(busyKey);
      setBusyAppKeys((prev) => new Set(prev).add(busyKey));

      const prevSnapshot =
        appRulesRef.current.find((r) => r.id === ruleId) ?? null;
      setAppRulesOptimistic((prev) => prev.filter((r) => r.id !== ruleId));

      try {
        await larkApi.deleteAppRule(ruleId);
      } catch (err) {
        if (prevSnapshot) {
          setAppRulesOptimistic((prev) =>
            prev.some((r) => r.id === ruleId) ? prev : [...prev, prevSnapshot]
          );
        }
        void refreshStatus().catch(() => {});
        notify(formatError(err), "error");
      } finally {
        busyAppKeysRef.current.delete(busyKey);
        setBusyAppKeys((prev) => {
          const next = new Set(prev);
          next.delete(busyKey);
          return next;
        });
      }
    },
    [notify, refreshStatus, setAppRulesOptimistic]
  );

  // Persistent component update & service actions (survive tab switches)
  const runComponentUpdate = useCallback(
    async (component: ManagedComponentId): Promise<boolean> => {
      if (updatingComponentRef.current || serviceActionRef.current) return false;
      updatingComponentRef.current = true;
      setUpdatingComponent(component);
      setComponentProgress({
        component,
        stage: "checking",
        message: "Подготовка загрузки…",
        downloadedBytes: 0,
        totalBytes: null,
      });
      try {
        const res =
          component === "mihomo"
            ? await larkApi.updateMihomoComponent()
            : component === "proxifyre"
              ? await larkApi.updateProxifyreComponent()
              : await larkApi.updateGeodbComponent();
        notify(res.message, "ok");
        await Promise.allSettled([refreshServiceStatus(), refreshStatus()]);
        return true;
      } catch (err) {
        notify(formatError(err), "error");
        return false;
      } finally {
        updatingComponentRef.current = false;
        setUpdatingComponent(null);
        setComponentProgress(null);
      }
    },
    [notify, refreshServiceStatus, refreshStatus]
  );

  const runServiceAction = useCallback(
    async (install: boolean) => {
      if (serviceActionRef.current || updatingComponentRef.current) return;
      serviceActionRef.current = true;
      setServiceAction(install ? "install" : "uninstall");
      try {
        if (install) {
          await larkApi.installService();
          notify("Служба установлена", "ok");
        } else {
          await larkApi.uninstallService();
          notify("Служба удалена", "info");
        }
      } catch (err) {
        notify(formatError(err), "error");
      } finally {
        await Promise.allSettled([refreshServiceStatus(), refreshStatus()]);
        serviceActionRef.current = false;
        setServiceAction(null);
      }
    },
    [notify, refreshServiceStatus, refreshStatus]
  );

  const value = useMemo<AppContextValue>(
    () => ({
      page,
      setPage,
      status,
      settings,
      profiles,
      appRules,
      networkRules,
      serviceStatus,
      loading,
      togglingVpn,
      vpnAction,
      applyingChanges,
      switchingProfileId,
      busyAppKeys,
      updatingComponent,
      componentProgress,
      serviceAction,
      toggleVpn,
      switchProfile,
      updateSettings,
      saveAppRuleOptimistic,
      deleteAppRuleOptimistic,
      runComponentUpdate,
      runServiceAction,
      setAppRulesOptimistic,
      setNetworkRulesOptimistic,
      refreshStatus,
      refreshProfiles,
      refreshAppRules,
      refreshNetworkRules,
      refreshConnections,
      refreshServiceStatus,
      notify,
    }),
    [
      appRules,
      applyingChanges,
      busyAppKeys,
      componentProgress,
      deleteAppRuleOptimistic,
      loading,
      networkRules,
      notify,
      page,
      profiles,
      refreshAppRules,
      refreshConnections,
      refreshNetworkRules,
      refreshProfiles,
      refreshServiceStatus,
      refreshStatus,
      runComponentUpdate,
      runServiceAction,
      saveAppRuleOptimistic,
      serviceAction,
      serviceStatus,
      setAppRulesOptimistic,
      setNetworkRulesOptimistic,
      settings,
      status,
      switchProfile,
      switchingProfileId,
      toggleVpn,
      togglingVpn,
      updatingComponent,
      updateSettings,
      vpnAction,
    ]
  );

  return (
    <AppContext.Provider value={value}>
      <TrafficContext.Provider value={traffic}>
        <ConnectionsContext.Provider value={connections}>
          <ConnectionsCountContext.Provider value={connections.length}>
            {children}
          </ConnectionsCountContext.Provider>
        </ConnectionsContext.Provider>
      </TrafficContext.Provider>
      {toasts.length > 0 && (
        <div className="pointer-events-none fixed right-4 bottom-4 z-[70] flex flex-col items-end gap-1.5">
          {toasts.map((toast) => (
            <div
              key={toast.id}
              className={cn(
                "animate-lark-fade pointer-events-auto max-w-[340px] rounded-lg border px-3 py-2 text-[12px] font-medium shadow-lg",
                toast.tone === "error" &&
                  "border-[var(--status-danger)]/35 bg-[var(--surface)] text-[var(--status-danger)]",
                toast.tone === "ok" &&
                  "border-[var(--status-ok)]/35 bg-[var(--surface)] text-[var(--status-ok)]",
                toast.tone === "info" &&
                  "border-[var(--border-strong)] bg-[var(--surface)] text-[var(--text-primary)]"
              )}
            >
              {toast.message}
            </div>
          ))}
        </div>
      )}
    </AppContext.Provider>
  );
}

export function useApp(): AppContextValue {
  const ctx = useContext(AppContext);
  if (!ctx) throw new Error("useApp must be used inside AppProvider");
  return ctx;
}

export function useTraffic(): TrafficSample {
  return useContext(TrafficContext);
}

export function useConnections(): EnrichedConnection[] {
  return useContext(ConnectionsContext);
}

export function useConnectionsCount(): number {
  return useContext(ConnectionsCountContext);
}
