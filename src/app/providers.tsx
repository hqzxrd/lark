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
  RunningProcessInfo,
  RuntimeStatus,
  ServiceStatus,
  ThemeMode,
  TrafficSample,
} from "@/shared/api/types";
import { cn, formatError, getAppTargetKey } from "@/shared/lib/format";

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
  bindPhysicalInterface: true,
  protectedDns: false,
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

function isDocumentHidden(): boolean {
  return (
    typeof document !== "undefined" && document.visibilityState === "hidden"
  );
}

function isSameServiceStatus(
  a: ServiceStatus | null,
  b: ServiceStatus | null
): boolean {
  if (Object.is(a, b)) return true;
  if (!a || !b) return false;
  const keysA = Object.keys(a) as Array<keyof ServiceStatus>;
  const keysB = Object.keys(b) as Array<keyof ServiceStatus>;
  if (keysA.length !== keysB.length) return false;
  for (const key of keysA) {
    const valA = a[key];
    const valB = b[key];
    if (Array.isArray(valA) && Array.isArray(valB)) {
      if (valA.length !== valB.length) return false;
      for (let i = 0; i < valA.length; i += 1) {
        if (!Object.is(valA[i], valB[i])) return false;
      }
      continue;
    }
    if (!Object.is(valA, valB)) return false;
  }
  return true;
}

function mergeProfilesWithLiveLatencies(
  incoming: Profile[],
  prev: Profile[],
  latencyUpdatedAt: Map<string, number>,
  requestStartedAt: number
): Profile[] {
  const incomingIds = new Set(incoming.map((p) => p.id));
  for (const id of Array.from(latencyUpdatedAt.keys())) {
    if (!incomingIds.has(id)) {
      latencyUpdatedAt.delete(id);
    }
  }
  if (prev.length === 0) return incoming;
  const byId = new Map(prev.map((p) => [p.id, p]));
  return incoming.map((p) => {
    const existing = byId.get(p.id);
    if (!existing) return p;
    if (
      existing.server !== p.server ||
      existing.port !== p.port ||
      existing.protocol !== p.protocol
    ) {
      latencyUpdatedAt.delete(p.id);
      return p;
    }
    return (latencyUpdatedAt.get(p.id) ?? 0) >= requestStartedAt
      ? { ...p, latencyMs: existing.latencyMs }
      : p;
  });
}

function normalizeWinPath(value: unknown): string {
  if (typeof value !== "string") return "";
  return value.trim().toLowerCase().replace(/\//g, "\\").replace(/\\+$/, "");
}

function getRuleBusyKey(rule: AppRule): string {
  return getAppTargetKey(rule.target) || `rule:${rule.id}`;
}

function ruleMatchesRunningProc(
  rule: AppRule,
  proc: RunningProcessInfo
): boolean {
  if (!rule?.target || !proc) return false;
  const procKey = getAppTargetKey(proc.suggestedTarget);
  const ruleKey = getAppTargetKey(rule.target);
  if (procKey && ruleKey && procKey === ruleKey) {
    return true;
  }
  const procPath = normalizeWinPath(proc.executablePath);
  const { target } = rule;
  switch (target.kind) {
    case "exactPath": {
      const exact = normalizeWinPath(target.path);
      return Boolean(procPath && exact) && procPath === exact;
    }
    case "pathPrefix": {
      const prefix = normalizeWinPath(target.prefix);
      return (
        Boolean(procPath && prefix) &&
        (procPath === prefix || procPath.startsWith(`${prefix}\\`))
      );
    }
    case "wildcardPattern": {
      const pattern = normalizeWinPath(target.pattern);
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
      const msix = target as unknown as {
        packageFamilyName?: string;
        package_family_name?: string;
        extraDataPrefixes?: string[];
        extra_data_prefixes?: string[];
      };
      const rulePfn = (msix.packageFamilyName ?? msix.package_family_name ?? "")
        .trim()
        .toLowerCase();
      const procPfn = (proc.packageFamilyName ?? "").trim().toLowerCase();
      if (procPfn && rulePfn && procPfn === rulePfn) {
        return true;
      }
      const prefixes = msix.extraDataPrefixes ?? msix.extra_data_prefixes;
      if (procPath && Array.isArray(prefixes)) {
        for (const rawPrefix of prefixes) {
          const prefix = normalizeWinPath(rawPrefix);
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

function collectActivePidsForRule(
  rule: AppRule,
  procs: RunningProcessInfo[]
): Set<number> {
  const pids = new Set<number>();
  for (const p of procs) {
    if (
      p &&
      typeof p === "object" &&
      p.hasActiveSockets &&
      ruleMatchesRunningProc(rule, p)
    ) {
      pids.add(p.pid);
    }
  }
  return pids;
}

function setsEqual(a: Set<string>, b: Set<string>): boolean {
  if (a.size !== b.size) return false;
  for (const item of a) {
    if (!b.has(item)) return false;
  }
  return true;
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
  restartHintKeys: Set<string>;
  updatingComponent: ManagedComponentId | null;
  componentProgress: ComponentProgressEvent | null;
  serviceAction: ServiceActionKind;
  toggleVpn: () => Promise<void>;
  switchProfile: (profileId: string) => Promise<void>;
  updateSettings: (patch: Partial<AppSettings>) => Promise<void>;
  saveAppRuleOptimistic: (busyKey: string, rule: AppRule) => Promise<void>;
  deleteAppRuleOptimistic: (busyKey: string, ruleId: string) => Promise<void>;
  reportRunningProcesses: (procs: RunningProcessInfo[]) => void;
  runComponentUpdate: (component: ManagedComponentId) => Promise<boolean>;
  runServiceAction: (install: boolean) => Promise<void>;
  setAppRulesOptimistic: (updater: (prev: AppRule[]) => AppRule[]) => void;
  setNetworkRulesOptimistic: (updater: (prev: NetworkRule[]) => NetworkRule[]) => void;
  refreshStatus: () => Promise<void>;
  refreshSettings: () => Promise<void>;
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
  const [restartHintKeys, setRestartHintKeys] = useState<Set<string>>(
    () => new Set()
  );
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
  const restartBaselinePidsRef = useRef<Map<string, Set<number>>>(new Map());
  const latestRunningProcsRef = useRef<RunningProcessInfo[] | null>(null);
  const updatingComponentRef = useRef(false);
  const serviceActionRef = useRef(false);
  const settingsQueueRef = useRef<Promise<void>>(Promise.resolve());
  const statusEpochRef = useRef(0);
  const connectionsEpochRef = useRef(0);
  const refreshStatusSeqRef = useRef(0);
  const committedRefreshSeqRef = useRef(0);
  const liveStatusSeenRef = useRef(false);
  const liveConnectionsSeenRef = useRef(false);
  const latestTrafficRef = useRef<TrafficSample>(DEFAULT_TRAFFIC);
  const hasPendingTrafficRef = useRef(false);
  const pendingConnectionsRef = useRef<EnrichedConnection[] | null>(null);
  const dirtyProfilesRef = useRef(false);
  const dirtyAppRulesRef = useRef(false);
  const dirtyNetworkRulesRef = useRef(false);
  const dirtySettingsRef = useRef(false);
  const latencyUpdatedAtRef = useRef<Map<string, number>>(new Map());
  const lastServersSweepRef = useRef(0);

  const syncRestartHintKeysState = useCallback(() => {
    const next = new Set(restartBaselinePidsRef.current.keys());
    setRestartHintKeys((prev) => (setsEqual(prev, next) ? prev : next));
  }, []);

  const reportRunningProcesses = useCallback(
    (procs: RunningProcessInfo[]) => {
      const arr = ensureArray(procs);
      latestRunningProcsRef.current = arr;
      if (restartBaselinePidsRef.current.size === 0) return;

      for (const [key, baselinePids] of Array.from(
        restartBaselinePidsRef.current.entries()
      )) {
        const rule = appRulesRef.current.find(
          (r) => r.enabled && getRuleBusyKey(r) === key
        );
        if (!rule) {
          restartBaselinePidsRef.current.delete(key);
          continue;
        }
        const alivePids = new Set<number>();
        for (const p of arr) {
          if (
            p &&
            typeof p === "object" &&
            p.hasActiveSockets &&
            baselinePids.has(p.pid) &&
            ruleMatchesRunningProc(rule, p)
          ) {
            alivePids.add(p.pid);
          }
        }
        if (alivePids.size === 0) {
          restartBaselinePidsRef.current.delete(key);
        } else if (alivePids.size !== baselinePids.size) {
          restartBaselinePidsRef.current.set(key, alivePids);
        }
      }
      syncRestartHintKeysState();
    },
    [syncRestartHintKeysState]
  );

  const captureRestartBaselineForRule = useCallback(
    (busyKey: string, rule: AppRule) => {
      const isVpnActive =
        statusRef.current.state === "connected" ||
        statusRef.current.state === "degraded";
      if (!isVpnActive || !rule.enabled) return;

      const cached = latestRunningProcsRef.current;
      if (cached) {
        const pids = collectActivePidsForRule(rule, cached);
        if (pids.size > 0) {
          restartBaselinePidsRef.current.set(busyKey, pids);
          syncRestartHintKeysState();
        }
      }

      // Always probe fresh running processes so stale cached PIDs cannot hide new sockets
      void larkApi
        .listRunningApps()
        .then((fresh) => {
          const arr = ensureArray(fresh);
          reportRunningProcesses(arr);
          const stillVpnActive =
            statusRef.current.state === "connected" ||
            statusRef.current.state === "degraded";
          const currentRule = appRulesRef.current.find(
            (r) => r.enabled && getRuleBusyKey(r) === busyKey
          );
          if (!stillVpnActive || !currentRule) return;
          const pids = collectActivePidsForRule(currentRule, arr);
          if (pids.size > 0) {
            restartBaselinePidsRef.current.set(busyKey, pids);
          } else {
            restartBaselinePidsRef.current.delete(busyKey);
          }
          syncRestartHintKeysState();
        })
        .catch(() => {});
    },
    [reportRunningProcesses, syncRestartHintKeysState]
  );

  const commitStatus = useCallback(
    (raw: RuntimeStatus) => {
      const prevState = statusRef.current.state;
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
        connectionsEpochRef.current += 1;
        pendingConnectionsRef.current = null;
        setConnections((prev) => (prev.length === 0 ? prev : []));
        latestTrafficRef.current = DEFAULT_TRAFFIC;
        hasPendingTrafficRef.current = false;
        setTraffic(DEFAULT_TRAFFIC);
        if (restartBaselinePidsRef.current.size > 0) {
          restartBaselinePidsRef.current.clear();
          syncRestartHintKeysState();
        }
        return;
      }

      const wasActive =
        prevState === "connected" || prevState === "degraded";
      const isNowActive =
        normalized.state === "connected" || normalized.state === "degraded";
      if (!wasActive && isNowActive) {
        void larkApi
          .listRunningApps()
          .then((fresh) => {
            const arr = ensureArray(fresh);
            reportRunningProcesses(arr);
            const stillVpnActive =
              statusRef.current.state === "connected" ||
              statusRef.current.state === "degraded";
            if (!stillVpnActive) return;
            for (const rule of appRulesRef.current) {
              if (!rule.enabled) continue;
              const pids = collectActivePidsForRule(rule, arr);
              if (pids.size > 0) {
                const key = getRuleBusyKey(rule);
                const existing = restartBaselinePidsRef.current.get(key);
                if (existing) {
                  for (const pid of pids) existing.add(pid);
                } else {
                  restartBaselinePidsRef.current.set(key, pids);
                }
              }
            }
            syncRestartHintKeysState();
          })
          .catch(() => {});
      }
    },
    [reportRunningProcesses, syncRestartHintKeysState]
  );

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
    const epoch = statusEpochRef.current;
    const seq = ++refreshStatusSeqRef.current;
    const next = await larkApi.getStatus();
    if (
      statusEpochRef.current !== epoch ||
      seq < committedRefreshSeqRef.current
    ) {
      return;
    }
    committedRefreshSeqRef.current = seq;
    commitStatus(next);
  }, [commitStatus]);

  const refreshSettings = useCallback(async () => {
    dirtySettingsRef.current = true;
    const run = settingsQueueRef.current.then(async () => {
      const cfg = await larkApi.getSettings();
      const normalized = normalizeSettings(cfg);
      if (liveStatusSeenRef.current) {
        normalized.activeProfileId = statusRef.current.activeProfileId;
      }
      settingsRef.current = normalized;
      setSettings(normalized);
    });
    settingsQueueRef.current = run.catch(() => {});
    await run;
  }, []);

  const refreshProfiles = useCallback(async () => {
    dirtyProfilesRef.current = true;
    const requestStartedAt = Date.now();
    const list = ensureArray(await larkApi.listProfiles());
    setProfiles((prev) =>
      mergeProfilesWithLiveLatencies(
        list,
        prev,
        latencyUpdatedAtRef.current,
        requestStartedAt
      )
    );
  }, []);

  const refreshAppRules = useCallback(async () => {
    dirtyAppRulesRef.current = true;
    const prevSnapshot = appRulesRef.current;
    const arr = ensureArray(await larkApi.listAppRules());

    let nextRules = arr;
    const busy = busyAppKeysRef.current;
    if (busy.size > 0) {
      const isBusy = (r: AppRule) =>
        busy.has(getRuleBusyKey(r)) || busy.has(`rule:${r.id}`);
      const prevBusyByKey = new Map<string, AppRule>();
      const prevBusyById = new Map<string, AppRule>();
      for (const r of prevSnapshot) {
        if (isBusy(r)) {
          prevBusyByKey.set(getRuleBusyKey(r), r);
          prevBusyById.set(r.id, r);
        }
      }
      const usedBusyIds = new Set<string>();
      const merged: AppRule[] = [];
      for (const r of arr) {
        if (!isBusy(r)) {
          merged.push(r);
          continue;
        }
        const optimistic =
          prevBusyById.get(r.id) ?? prevBusyByKey.get(getRuleBusyKey(r));
        if (optimistic && !usedBusyIds.has(optimistic.id)) {
          usedBusyIds.add(optimistic.id);
          merged.push(optimistic);
        }
      }
      for (const r of prevSnapshot) {
        if (isBusy(r) && !usedBusyIds.has(r.id)) {
          usedBusyIds.add(r.id);
          merged.push(r);
        }
      }
      nextRules = merged;
    }

    const prevEnabledKeys = new Set(
      prevSnapshot.filter((r) => r.enabled).map((r) => getRuleBusyKey(r))
    );
    appRulesRef.current = nextRules;
    setAppRules(nextRules);

    const nextEnabledKeys = new Set(
      nextRules.filter((r) => r.enabled).map((r) => getRuleBusyKey(r))
    );
    let removedAny = false;
    for (const key of Array.from(restartBaselinePidsRef.current.keys())) {
      if (!nextEnabledKeys.has(key)) {
        restartBaselinePidsRef.current.delete(key);
        removedAny = true;
      }
    }
    if (removedAny) {
      syncRestartHintKeysState();
    }
    for (const r of nextRules) {
      const key = getRuleBusyKey(r);
      if (r.enabled && !prevEnabledKeys.has(key)) {
        captureRestartBaselineForRule(key, r);
      }
    }
  }, [captureRestartBaselineForRule, syncRestartHintKeysState]);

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
    const epoch = connectionsEpochRef.current;
    const list = ensureArray(await larkApi.listConnections());
    if (connectionsEpochRef.current !== epoch) return;
    if (isDocumentHidden()) {
      pendingConnectionsRef.current = list;
    } else {
      pendingConnectionsRef.current = null;
      setConnections(list);
    }
  }, []);

  const refreshServiceStatus = useCallback(async () => {
    const next = (await larkApi.getServiceStatus()) ?? null;
    setServiceStatus((prev) => (isSameServiceStatus(prev, next) ? prev : next));
  }, []);

  useEffect(() => {
    if (typeof document === "undefined") return;
    const flushAndSync = () => {
      if (hasPendingTrafficRef.current) {
        hasPendingTrafficRef.current = false;
        setTraffic(latestTrafficRef.current);
      }
      if (pendingConnectionsRef.current !== null) {
        const nextConns = pendingConnectionsRef.current;
        pendingConnectionsRef.current = null;
        setConnections(nextConns);
      }
      if (
        statusRef.current.state === "connected" ||
        statusRef.current.state === "degraded"
      ) {
        void refreshConnections().catch(() => {});
      }
    };
    const onVisibilityChange = () => {
      if (document.visibilityState !== "visible") return;
      flushAndSync();
    };
    const onFocus = () => {
      flushAndSync();
    };
    document.addEventListener("visibilitychange", onVisibilityChange);
    window.addEventListener("focus", onFocus);
    return () => {
      document.removeEventListener("visibilitychange", onVisibilityChange);
      window.removeEventListener("focus", onFocus);
    };
  }, [refreshConnections]);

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

    const initStatusEpoch = statusEpochRef.current;
    const initSeq = ++refreshStatusSeqRef.current;
    larkApi
      .getStatus()
      .then((st) => {
        if (
          active &&
          !liveStatusSeenRef.current &&
          statusEpochRef.current === initStatusEpoch &&
          initSeq >= committedRefreshSeqRef.current
        ) {
          committedRefreshSeqRef.current = initSeq;
          commitStatus(st);
        }
      })
      .catch(() => {})
      .finally(doneOne);

    const profilesRequestStartedAt = Date.now();
    larkApi
      .listProfiles()
      .then((prof) => {
        if (!active || dirtyProfilesRef.current) return;
        const list = ensureArray(prof);
        setProfiles((prev) =>
          mergeProfilesWithLiveLatencies(
            list,
            prev,
            latencyUpdatedAtRef.current,
            profilesRequestStartedAt
          )
        );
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

    const initConnectionsEpoch = connectionsEpochRef.current;
    larkApi
      .listConnections()
      .then((conns) => {
        if (
          active &&
          !liveConnectionsSeenRef.current &&
          connectionsEpochRef.current === initConnectionsEpoch
        ) {
          const arr = ensureArray(conns);
          if (isDocumentHidden()) {
            pendingConnectionsRef.current = arr;
          } else {
            pendingConnectionsRef.current = null;
            setConnections(arr);
          }
        }
      })
      .catch(() => {})
      .finally(doneOne);

    larkApi
      .getServiceStatus()
      .then((svc) => {
        if (active) {
          const normalized = svc ?? null;
          setServiceStatus((prev) =>
            isSameServiceStatus(prev, normalized) ? prev : normalized
          );
        }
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
            statusEpochRef.current += 1;
            commitStatus(next);
          }
        }),
        subscribeTraffic((sample) => {
          if (!disposed) {
            const next = normalizeTraffic(sample);
            latestTrafficRef.current = next;
            if (isDocumentHidden()) {
              hasPendingTrafficRef.current = true;
            } else {
              hasPendingTrafficRef.current = false;
              setTraffic(next);
            }
          }
        }),
        subscribeConnections((list) => {
          if (!disposed) {
            const arr = ensureArray(list);
            liveConnectionsSeenRef.current = true;
            connectionsEpochRef.current += 1;
            if (isDocumentHidden()) {
              pendingConnectionsRef.current = arr;
            } else {
              pendingConnectionsRef.current = null;
              setConnections(arr);
            }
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
    statusEpochRef.current += 1;
    setVpnAction(shouldDisconnect ? "disconnecting" : "connecting");
    try {
      const next = shouldDisconnect
        ? await larkApi.disconnectVpn()
        : await larkApi.connectVpn();
      statusEpochRef.current += 1;
      commitStatus(next);
    } catch (err) {
      notify(formatError(err), "error");
      const fallbackEpoch = statusEpochRef.current;
      try {
        const fallback = await larkApi.getStatus();
        if (statusEpochRef.current === fallbackEpoch) {
          commitStatus(fallback);
        }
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
      statusEpochRef.current += 1;
      setSwitchingProfileId(profileId);
      try {
        const next = await larkApi.switchProfile(profileId);
        statusEpochRef.current += 1;
        commitStatus(next);
      } catch (err) {
        notify(formatError(err), "error");
        const fallbackEpoch = statusEpochRef.current;
        try {
          const fallback = await larkApi.getStatus();
          if (statusEpochRef.current === fallbackEpoch) {
            commitStatus(fallback);
          }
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
        appRulesRef.current.find(
          (r) => r.id === rule.id || getRuleBusyKey(r) === busyKey
        ) ?? null;
      const wasEnabled = Boolean(prevSnapshot?.enabled);

      setAppRulesOptimistic((prev) => {
        const idx = prev.findIndex((r) => r.id === rule.id);
        if (idx >= 0) {
          const next = [...prev];
          next[idx] = rule;
          return next;
        }
        return [...prev, rule];
      });

      if (!rule.enabled) {
        if (restartBaselinePidsRef.current.delete(busyKey)) {
          syncRestartHintKeysState();
        }
      } else if (!wasEnabled) {
        captureRestartBaselineForRule(busyKey, rule);
      }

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
        if (!wasEnabled && restartBaselinePidsRef.current.delete(busyKey)) {
          syncRestartHintKeysState();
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
    [
      captureRestartBaselineForRule,
      notify,
      refreshStatus,
      setAppRulesOptimistic,
      syncRestartHintKeysState,
    ]
  );

  const deleteAppRuleOptimistic = useCallback(
    async (busyKey: string, ruleId: string) => {
      if (busyAppKeysRef.current.has(busyKey)) return;
      busyAppKeysRef.current.add(busyKey);
      setBusyAppKeys((prev) => new Set(prev).add(busyKey));

      const prevSnapshot =
        appRulesRef.current.find((r) => r.id === ruleId) ?? null;
      setAppRulesOptimistic((prev) => prev.filter((r) => r.id !== ruleId));
      if (restartBaselinePidsRef.current.delete(busyKey)) {
        syncRestartHintKeysState();
      }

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
    [notify, refreshStatus, setAppRulesOptimistic, syncRestartHintKeysState]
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
        await Promise.allSettled([
          refreshServiceStatus(),
          refreshStatus(),
          refreshSettings(),
        ]);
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
    [notify, refreshServiceStatus, refreshSettings, refreshStatus]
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
      restartHintKeys,
      updatingComponent,
      componentProgress,
      serviceAction,
      toggleVpn,
      switchProfile,
      updateSettings,
      saveAppRuleOptimistic,
      deleteAppRuleOptimistic,
      reportRunningProcesses,
      runComponentUpdate,
      runServiceAction,
      setAppRulesOptimistic,
      setNetworkRulesOptimistic,
      refreshStatus,
      refreshSettings,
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
      refreshSettings,
      refreshStatus,
      reportRunningProcesses,
      restartHintKeys,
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
