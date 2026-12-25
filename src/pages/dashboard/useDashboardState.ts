/**
 * Coordinates Dashboard state, pinned apps, warning actions, and profile switch feedback.
 * All quick actions run through `useAsyncAction` to prevent double-click re-entry.
 */

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useConfig, useUi, useVpn } from "@/app/runtime";
import { larkApi } from "@/shared/api/tauri";
import type { AppRule } from "@/shared/api/types";
import { formatError } from "@/shared/i18n";
import { getRuleBusyKey } from "@/shared/lib/app-matching";
import { useAsyncAction } from "@/shared/lib/useAsyncAction";
import { useIsMountedRef } from "@/shared/lib/useIsMountedRef";
import { buildDisplayWarnings, buildHomeApps, resolveActiveProfile } from "./dashboard-builders";
import { useDashboardProcesses } from "./useDashboardProcesses";

export type { HomeAppItem } from "./dashboard-builders";

const SERVER_FLASH_DURATION_MS = 460;

export function useDashboardState() {
  const { loading, setPage, notify } = useUi();
  const {
    status,
    togglingVpn,
    vpnAction,
    applyingChanges,
    switchingProfileId,
    toggleVpn,
    switchProfile,
    refreshStatus,
  } = useVpn();
  const {
    settings,
    profiles,
    appRules,
    busyAppKeys,
    restartHintKeys,
    updateSettings,
    saveAppRuleOptimistic,
    reportRunningProcesses,
  } = useConfig();

  const { busy: ruDirectBusy, run: runRuDirect } = useAsyncAction();
  const { busy: disablingSysProxy, run: runDisableSysProxy } = useAsyncAction();
  const { busy: disablingUdpOffload, run: runDisableUdpOffload } = useAsyncAction();
  const [serverFlashing, setServerFlashing] = useState(false);
  const [appsTickKey, setAppsTickKey] = useState(0);

  const serverFlashTimerRef = useRef<number | null>(null);
  const prevActiveAppsRef = useRef<number | null>(null);
  const mountedRef = useIsMountedRef();

  useEffect(() => {
    return () => {
      if (serverFlashTimerRef.current !== null) {
        window.clearTimeout(serverFlashTimerRef.current);
      }
    };
  }, []);

  const runningProcesses = useDashboardProcesses(appRules.length > 0, status.state, reportRunningProcesses);

  const displayWarnings = useMemo(() => buildDisplayWarnings(status), [status]);

  const activeProfile = useMemo(
    () => resolveActiveProfile(profiles, status.activeProfileId, settings.activeProfileId),
    [profiles, settings.activeProfileId, status.activeProfileId],
  );

  const activeApps = useMemo(() => appRules.filter((r) => r.enabled), [appRules]);

  useEffect(() => {
    if (loading) {
      prevActiveAppsRef.current = activeApps.length;
      return;
    }
    if (prevActiveAppsRef.current !== null && prevActiveAppsRef.current !== activeApps.length) {
      setAppsTickKey((k) => k + 1);
    }
    prevActiveAppsRef.current = activeApps.length;
  }, [activeApps.length, loading]);

  const homeApps = useMemo(() => buildHomeApps(appRules, runningProcesses), [appRules, runningProcesses]);

  const handleToggleRuDirect = useCallback(
    (ruDirect: boolean) => runRuDirect(() => updateSettings({ ruDirect })),
    [runRuDirect, updateSettings],
  );

  const handleToggleHomeApp = useCallback(
    (rule: AppRule, next: boolean) => {
      const updated: AppRule = next
        ? { ...rule, enabled: true, pinned: true }
        : {
            ...rule,
            enabled: false,
            killSwitch: false,
            killSwitchPersistent: false,
          };
      void saveAppRuleOptimistic(getRuleBusyKey(rule), updated);
    },
    [saveAppRuleOptimistic],
  );

  const handleSelectProfile = useCallback(
    async (profileId: string) => {
      await switchProfile(profileId);
      if (!mountedRef.current) return;
      setServerFlashing(true);
      if (serverFlashTimerRef.current !== null) {
        window.clearTimeout(serverFlashTimerRef.current);
      }
      serverFlashTimerRef.current = window.setTimeout(() => {
        if (mountedRef.current) setServerFlashing(false);
        serverFlashTimerRef.current = null;
      }, SERVER_FLASH_DURATION_MS);
    },
    [switchProfile],
  );

  const handleDisableSystemProxy = useCallback(
    () =>
      runDisableSysProxy(async () => {
        try {
          await larkApi.disableSystemProxy();
          await refreshStatus();
          notify("Системный прокси Windows отключён", "ok");
        } catch (err) {
          notify(formatError(err), "error");
        }
      }),
    [notify, refreshStatus, runDisableSysProxy],
  );

  const handleDisableUdpOffload = useCallback(
    () =>
      runDisableUdpOffload(async () => {
        try {
          await larkApi.disableUdpOffload();
          await refreshStatus();
          notify("Windows UDP Offload (URO/USO) отключён", "ok");
        } catch (err) {
          notify(formatError(err), "error");
        }
      }),
    [notify, refreshStatus, runDisableUdpOffload],
  );

  return {
    status,
    settings,
    profiles,
    togglingVpn,
    vpnAction,
    applyingChanges,
    switchingProfileId,
    busyAppKeys,
    restartHintKeys,
    toggleVpn,
    setPage,
    ruDirectBusy,
    disablingSysProxy,
    disablingUdpOffload,
    runningProcessesLoaded: runningProcesses !== null,
    serverFlashing,
    appsTickKey,
    displayWarnings,
    activeProfile,
    activeApps,
    homeApps,
    handleToggleRuDirect,
    handleToggleHomeApp,
    handleSelectProfile,
    handleDisableSystemProxy,
    handleDisableUdpOffload,
  };
}
