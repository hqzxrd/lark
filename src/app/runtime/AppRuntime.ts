/**
 * Composition root for application-level runtime controllers and side effects.
 * Wires cross-store callbacks synchronously in the constructor and exposes a
 * React 19 StrictMode-safe `mount()` lifecycle that never poisons the instance.
 */

import {
  larkApi,
  subscribeApplying,
  subscribeComponentProgress,
  subscribeConnections,
  subscribeLatencies,
  subscribeStatus,
  subscribeTraffic,
} from "@/shared/api/tauri";
import type { PageId, ThemeMode } from "@/shared/api/types";
import { isVpnActiveState } from "@/shared/lib/format";
import { ConfigStore } from "./configStore";
import { LiveStreamsStore } from "./liveStreams";
import { RestartHintsTracker } from "./restartHints";
import { ServiceStore } from "./serviceStore";
import { StatusStore } from "./statusStore";
import { ObservableStore } from "./store";
import { ToastStore } from "./toastStore";

export interface UiSnapshot {
  page: PageId;
  loading: boolean;
}

const SERVERS_LATENCY_STALE_MS = 30_000;
const STATUS_FOCUS_REFRESH_MIN_INTERVAL_MS = 5_000;

function resolveThemeMode(theme: ThemeMode): "dark" | "light" {
  if (theme !== "system") return theme;
  const prefersDark =
    typeof window !== "undefined" &&
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-color-scheme: dark)").matches;
  return prefersDark ? "dark" : "light";
}

function applyThemeToDocument(theme: ThemeMode): void {
  if (typeof document === "undefined") return;
  const root = document.documentElement;
  const resolved = resolveThemeMode(theme);
  root.dataset.theme = resolved;
  root.classList.toggle("dark", resolved === "dark");
}

function statusSyncKey(status: ReturnType<StatusStore["getStatus"]>): string {
  return `${status.state}|${status.serviceConnected}|${status.interceptorActive}|${status.killSwitchActive}`;
}

export class AppRuntime {
  readonly ui = new ObservableStore<UiSnapshot>({ page: "dashboard", loading: true });
  readonly toast = new ToastStore();
  readonly status: StatusStore;
  readonly liveStreams: LiveStreamsStore;
  readonly restartHints: RestartHintsTracker;
  readonly config: ConfigStore;
  readonly service: ServiceStore;

  private lastServersSweepAt = 0;

  constructor() {
    this.status = new StatusStore({
      notify: this.toast.notify,
    });
    this.liveStreams = new LiveStreamsStore({
      getStatus: this.status.getStatus,
    });
    this.restartHints = new RestartHintsTracker({
      getStatus: this.status.getStatus,
      getAppRules: () => this.config.getAppRules(),
    });
    this.config = new ConfigStore({
      notify: this.toast.notify,
      getStatus: this.status.getStatus,
      hasSeenLiveStatus: this.status.hasSeenLiveStatus,
      refreshStatus: this.status.refresh,
      restartHints: this.restartHints,
    });
    this.service = new ServiceStore({
      notify: this.toast.notify,
      refreshStatus: this.status.refresh,
      refreshSettings: this.config.refreshSettings,
    });

    // Wire cross-store callbacks synchronously before mount or any event fires.
    this.status.setCallbacks({
      onDisconnected: () => {
        this.liveStreams.clearOnDisconnect();
        this.restartHints.clear();
      },
      onBecameActive: () => {
        void this.restartHints.captureBaselinesForEnabledRules();
        this.maybeSweepServerLatencies();
      },
      onActiveProfileSynced: (profileId) => {
        this.config.syncActiveProfileId(profileId);
      },
    });
  }

  readonly setPage = (page: PageId): void => {
    this.ui.update((prev) => (prev.page === page ? prev : { ...prev, page }));
    if (page === "servers") {
      this.maybeSweepServerLatencies();
    }
  };

  /**
   * Starts hydration, Tauri event subscriptions, service polling, and theme sync.
   * Returns a StrictMode-safe cleanup that releases mount resources without disposing stores.
   */
  mount(): () => void {
    let stopped = false;
    const isActive = () => !stopped;

    this.liveStreams.startListening();

    const stopTheme = this.attachThemeSync();
    const stopServiceSync = this.attachServiceStatusSync();
    const stopFocusRefresh = this.attachWindowFocusStatusRefresh(isActive);
    const stopEvents = this.subscribeEvents(isActive);

    this.service.startPolling(() => {
      const snap = this.status.getSnapshot();
      return this.ui.getSnapshot().loading || snap.vpnAction !== null || snap.status.state === "connecting";
    });

    this.hydrateAll(isActive);

    return () => {
      stopped = true;
      stopEvents();
      stopFocusRefresh();
      stopServiceSync();
      stopTheme();
      this.service.stopPolling();
      this.liveStreams.stopListening();
      this.toast.clear();
    };
  }

  dispose(): void {
    this.service.dispose();
    this.config.dispose();
    this.restartHints.dispose();
    this.liveStreams.dispose();
    this.status.dispose();
    this.toast.dispose();
  }

  private hydrateAll(isActive: () => boolean): void {
    const tasks: Array<Promise<void>> = [
      this.config.hydrateSettings(isActive),
      this.status.hydrate(isActive).then(() => {
        if (isActive()) {
          return this.liveStreams.hydrateConnections(isActive);
        }
      }),
      this.config.hydrateProfiles(isActive).then(() => {
        if (isActive()) {
          this.maybeSweepServerLatencies();
        }
      }),
      this.config.hydrateAppRules(isActive),
      this.config.hydrateNetworkRules(isActive),
      this.service.hydrate(isActive),
    ];

    void Promise.allSettled(tasks).finally(() => {
      if (isActive()) {
        this.ui.update((prev) => (prev.loading ? { ...prev, loading: false } : prev));
      }
    });
  }

  private subscribeEvents(isActive: () => boolean): () => void {
    const unlisteners: Array<() => void> = [];

    const bind = async () => {
      const results = await Promise.allSettled([
        subscribeStatus((next) => {
          if (isActive()) this.status.receiveLiveStatus(next);
        }),
        subscribeTraffic((sample) => {
          if (isActive()) this.liveStreams.handleLiveTraffic(sample);
        }),
        subscribeConnections((list) => {
          if (isActive()) this.liveStreams.handleLiveConnections(list);
        }),
        subscribeApplying((applying) => {
          if (isActive()) this.status.setApplyingChanges(applying);
        }),
        subscribeComponentProgress((ev) => {
          if (isActive()) this.service.receiveProgress(ev);
        }),
        subscribeLatencies((updates) => {
          if (isActive()) this.config.applyLiveLatencies(updates);
        }),
      ]);

      for (const res of results) {
        if (res.status !== "fulfilled") continue;
        if (isActive()) {
          unlisteners.push(res.value);
        } else {
          res.value();
        }
      }
    };

    void bind();

    return () => {
      for (const unlisten of unlisteners) {
        unlisten();
      }
    };
  }

  private attachServiceStatusSync(): () => void {
    let prevKey = statusSyncKey(this.status.getStatus());
    const syncServiceIfReady = () => {
      const snap = this.status.getSnapshot();
      if (this.ui.getSnapshot().loading || snap.vpnAction !== null || snap.status.state === "connecting") {
        return;
      }
      const nextKey = statusSyncKey(snap.status);
      if (nextKey === prevKey) return;
      prevKey = nextKey;
      void this.service.refresh().catch(() => {
        // Non-critical background sync.
      });
    };
    const unsubscribeStatus = this.status.subscribe(syncServiceIfReady);
    const unsubscribeUi = this.ui.subscribe(syncServiceIfReady);
    return () => {
      unsubscribeStatus();
      unsubscribeUi();
    };
  }

  private attachWindowFocusStatusRefresh(isActive: () => boolean): () => void {
    if (typeof window === "undefined" || typeof document === "undefined") {
      return () => {};
    }
    let lastRefreshedAt = 0;
    const refreshIfReady = () => {
      if (!isActive() || document.visibilityState === "hidden") return;
      const snap = this.status.getSnapshot();
      if (
        this.ui.getSnapshot().loading ||
        snap.togglingVpn ||
        snap.vpnAction !== null ||
        snap.switchingProfileId !== null ||
        snap.status.state === "connecting"
      ) {
        return;
      }
      const now = Date.now();
      if (now - lastRefreshedAt < STATUS_FOCUS_REFRESH_MIN_INTERVAL_MS) return;
      lastRefreshedAt = now;
      void this.status.refresh().catch(() => {
        // Non-critical background sync.
      });
    };
    window.addEventListener("focus", refreshIfReady);
    document.addEventListener("visibilitychange", refreshIfReady);
    return () => {
      window.removeEventListener("focus", refreshIfReady);
      document.removeEventListener("visibilitychange", refreshIfReady);
    };
  }

  private attachThemeSync(): () => void {
    let currentTheme = this.config.getSettings().theme;
    let media: MediaQueryList | null = null;
    const handleMediaChange = () => applyThemeToDocument("system");

    const syncMediaListener = (theme: ThemeMode) => {
      if (media) {
        media.removeEventListener("change", handleMediaChange);
        media = null;
      }
      if (theme === "system" && typeof window !== "undefined" && typeof window.matchMedia === "function") {
        media = window.matchMedia("(prefers-color-scheme: dark)");
        media.addEventListener("change", handleMediaChange);
      }
    };

    applyThemeToDocument(currentTheme);
    syncMediaListener(currentTheme);

    const unsubscribeConfig = this.config.subscribe(() => {
      const nextTheme = this.config.getSettings().theme;
      if (nextTheme === currentTheme) return;
      currentTheme = nextTheme;
      applyThemeToDocument(nextTheme);
      syncMediaListener(nextTheme);
    });

    return () => {
      unsubscribeConfig();
      if (media) {
        media.removeEventListener("change", handleMediaChange);
        media = null;
      }
    };
  }

  private maybeSweepServerLatencies(): void {
    if (this.ui.getSnapshot().page !== "servers") return;
    if (!isVpnActiveState(this.status.getStatus().state)) return;
    const profiles = this.config.getSnapshot().profiles;
    if (profiles.length === 0) return;
    const now = Date.now();
    if (now - this.lastServersSweepAt < SERVERS_LATENCY_STALE_MS) return;
    if (!this.config.hasStaleLatency(SERVERS_LATENCY_STALE_MS, now)) return;
    this.lastServersSweepAt = now;
    void larkApi.testAllDelays().catch(() => {
      // Silent background auto-ping.
    });
  }
}
