/**
 * Narrow React hooks subscribed to `AppRuntime` slices via `useSyncExternalStore`.
 * Context holds only the stable `AppRuntime` instance so `AppProvider` never re-renders on updates.
 */

import { createContext, useCallback, useContext, useMemo, useSyncExternalStore } from "react";
import type { AppRule, EnrichedConnection, TrafficSample } from "@/shared/api/types";
import type { AppRuntime } from "./AppRuntime";
import type { ToastItem } from "./toastStore";

export const AppRuntimeContext = createContext<AppRuntime | null>(null);

function useAppRuntime(): AppRuntime {
  const runtime = useContext(AppRuntimeContext);
  if (!runtime) {
    throw new Error("Runtime hooks must be used inside AppProvider");
  }
  return runtime;
}

export function useUi() {
  const runtime = useAppRuntime();
  const snap = useSyncExternalStore(runtime.ui.subscribe, runtime.ui.getSnapshot);
  return useMemo(
    () => ({
      page: snap.page,
      loading: snap.loading,
      setPage: runtime.setPage,
      notify: runtime.toast.notify,
    }),
    [runtime, snap],
  );
}

export function useVpn() {
  const runtime = useAppRuntime();
  const statusSnap = useSyncExternalStore(runtime.status.subscribe, runtime.status.getSnapshot);
  const serviceSnap = useSyncExternalStore(runtime.service.subscribe, runtime.service.getSnapshot);
  return useMemo(
    () => ({
      status: statusSnap.status,
      serviceStatus: serviceSnap.serviceStatus,
      togglingVpn: statusSnap.togglingVpn,
      vpnAction: statusSnap.vpnAction,
      applyingChanges: statusSnap.applyingChanges,
      switchingProfileId: statusSnap.switchingProfileId,
      updatingComponent: serviceSnap.updatingComponent,
      componentProgress: serviceSnap.componentProgress,
      serviceAction: serviceSnap.serviceAction,
      toggleVpn: runtime.status.toggleVpn,
      switchProfile: runtime.status.switchProfile,
      runComponentUpdate: runtime.service.runComponentUpdate,
      runServiceAction: runtime.service.runServiceAction,
      refreshStatus: runtime.status.refresh,
      refreshConnections: runtime.liveStreams.refreshConnections,
      refreshServiceStatus: runtime.service.refresh,
    }),
    [runtime, statusSnap, serviceSnap],
  );
}

export function useConfig() {
  const runtime = useAppRuntime();
  const configSnap = useSyncExternalStore(runtime.config.subscribe, runtime.config.getSnapshot);
  const restartHintKeys = useSyncExternalStore(runtime.restartHints.subscribe, runtime.restartHints.getSnapshot);
  return useMemo(
    () => ({
      settings: configSnap.settings,
      profiles: configSnap.profiles,
      appRules: configSnap.appRules,
      networkRules: configSnap.networkRules,
      busyAppKeys: configSnap.busyAppKeys,
      restartHintKeys,
      updateSettings: runtime.config.updateSettings,
      saveAppRuleOptimistic: runtime.config.saveAppRuleOptimistic,
      deleteAppRuleOptimistic: runtime.config.deleteAppRuleOptimistic,
      reportRunningProcesses: runtime.restartHints.reportRunningProcesses,
      setAppRulesOptimistic: runtime.config.setAppRulesOptimistic,
      setNetworkRulesOptimistic: runtime.config.setNetworkRulesOptimistic,
      refreshSettings: runtime.config.refreshSettings,
      refreshProfiles: runtime.config.refreshProfiles,
      refreshAppRules: runtime.config.refreshAppRules,
      refreshNetworkRules: runtime.config.refreshNetworkRules,
    }),
    [runtime, configSnap, restartHintKeys],
  );
}

/** Stable getter for reading fresh `appRules` inside async callbacks without a render-body ref. */
export function useAppRulesGetter(): () => AppRule[] {
  const runtime = useAppRuntime();
  return useCallback(() => runtime.config.getAppRules(), [runtime]);
}

export function useTraffic(): TrafficSample {
  const runtime = useAppRuntime();
  return useSyncExternalStore(runtime.liveStreams.traffic.subscribe, runtime.liveStreams.traffic.getSnapshot);
}

export function useConnections(): EnrichedConnection[] {
  const runtime = useAppRuntime();
  return useSyncExternalStore(runtime.liveStreams.connections.subscribe, runtime.liveStreams.connections.getSnapshot);
}

export function useConnectionsCount(): number {
  const runtime = useAppRuntime();
  return useSyncExternalStore(
    runtime.liveStreams.connectionsCount.subscribe,
    runtime.liveStreams.connectionsCount.getSnapshot,
  );
}

export function useToasts(): ToastItem[] {
  const runtime = useAppRuntime();
  return useSyncExternalStore(runtime.toast.subscribe, runtime.toast.getSnapshot);
}
