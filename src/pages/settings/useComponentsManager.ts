/**
 * Manages binary component path selection, service status refresh, and update checks on Settings.
 * Guards concurrent mutations via `useAsyncAction` and keeps UI updates unmount-safe.
 */

import { useCallback, useState } from "react";
import { type ManagedComponentId, useConfig, useUi, useVpn } from "@/app/runtime";
import { larkApi, pickExecutableFile, pickFolder } from "@/shared/api/tauri";
import type { ComponentsCheckReport } from "@/shared/api/types";
import { formatError, UI_MESSAGES } from "@/shared/i18n";
import { useAsyncAction } from "@/shared/lib/useAsyncAction";
import { useIsMountedRef } from "@/shared/lib/useIsMountedRef";

export function formatVersionBadge(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (/^v?\d/.test(trimmed)) {
    return trimmed.toLowerCase().startsWith("v") ? trimmed : `v${trimmed}`;
  }
  return trimmed;
}

export function useComponentsManager() {
  const { notify } = useUi();
  const {
    status,
    serviceStatus,
    updatingComponent,
    componentProgress,
    serviceAction,
    runComponentUpdate,
    runServiceAction,
    refreshServiceStatus,
    refreshStatus,
  } = useVpn();
  const { settings, updateSettings } = useConfig();

  const [pickingPath, setPickingPath] = useState<"mihomo" | "proxifyre" | null>(null);
  const [updatesReport, setUpdatesReport] = useState<ComponentsCheckReport | null>(null);

  const mountedRef = useIsMountedRef();
  const { run: runPathAction } = useAsyncAction();
  const { busy: serviceRefreshing, run: runServiceRefresh } = useAsyncAction();
  const { busy: checkingUpdates, run: runCheckUpdates } = useAsyncAction();

  const serviceBusy = serviceAction !== null;

  const runPathMutation = useCallback(
    (kind: "mihomo" | "proxifyre", task: () => Promise<void>) =>
      runPathAction(async () => {
        setPickingPath(kind);
        try {
          await task();
        } catch (err) {
          notify(formatError(err), "error");
        } finally {
          if (mountedRef.current) setPickingPath(null);
        }
      }),
    [notify, runPathAction],
  );

  const handlePickMihomo = useCallback(
    () =>
      runPathMutation("mihomo", async () => {
        const path = await pickExecutableFile("Выбрать mihomo.exe");
        if (!path) return;
        await updateSettings({ mihomoPath: path });
        await refreshStatus();
      }),
    [refreshStatus, runPathMutation, updateSettings],
  );

  const handleResetMihomo = useCallback(
    () =>
      runPathMutation("mihomo", async () => {
        await updateSettings({ mihomoPath: null });
        await refreshStatus();
      }),
    [refreshStatus, runPathMutation, updateSettings],
  );

  const handlePickProxifyre = useCallback(
    () =>
      runPathMutation("proxifyre", async () => {
        const dir = await pickFolder("Выбрать папку ProxiFyre");
        if (!dir) return;
        await updateSettings({ proxifyreDir: dir });
        await Promise.all([refreshServiceStatus(), refreshStatus()]);
      }),
    [refreshServiceStatus, refreshStatus, runPathMutation, updateSettings],
  );

  const handleResetProxifyre = useCallback(
    () =>
      runPathMutation("proxifyre", async () => {
        await updateSettings({ proxifyreDir: null });
        await Promise.all([refreshServiceStatus(), refreshStatus()]);
      }),
    [refreshServiceStatus, refreshStatus, runPathMutation, updateSettings],
  );

  const handleRefreshService = useCallback(
    () =>
      runServiceRefresh(async () => {
        try {
          await Promise.all([refreshServiceStatus(), refreshStatus()]);
        } catch (err) {
          notify(formatError(err), "error");
        }
      }),
    [notify, refreshServiceStatus, refreshStatus, runServiceRefresh],
  );

  const handleServiceAction = runServiceAction;

  const handleCheckUpdates = useCallback(async () => {
    if (updatingComponent !== null) return;
    await runCheckUpdates(async () => {
      try {
        const report = await larkApi.checkComponentUpdates();
        if (!mountedRef.current) return;
        setUpdatesReport(report);
        const hasAnyErr = report.mihomo.error && report.proxifyre.error && report.geodb.error;
        if (hasAnyErr) {
          notify(formatError(report.mihomo.error), "error");
        } else {
          notify(UI_MESSAGES.componentVersionsRefreshed, "info");
        }
      } catch (err) {
        notify(formatError(err), "error");
      }
    });
  }, [notify, runCheckUpdates, updatingComponent]);

  const handleUpdateComponent = useCallback(
    async (component: ManagedComponentId) => {
      const ok = await runComponentUpdate(component);
      if (ok && updatesReport && mountedRef.current) {
        const refreshed = await larkApi.checkComponentUpdates().catch(() => null);
        if (refreshed && mountedRef.current) setUpdatesReport(refreshed);
      }
    },
    [runComponentUpdate, updatesReport],
  );

  const rawProxifyreVersion =
    serviceStatus?.proxifyreInstalled === false ? null : serviceStatus?.proxifyreVersion || status.proxifyreVersion;

  return {
    settings,
    serviceStatus,
    updatingComponent,
    componentProgress,
    serviceAction,
    serviceBusy,
    pickingPath,
    serviceRefreshing,
    checkingUpdates,
    updatesReport,
    mihomoVersionLabel: formatVersionBadge(status.mihomoVersion),
    proxifyreVersionLabel: formatVersionBadge(rawProxifyreVersion),
    handlePickMihomo,
    handleResetMihomo,
    handlePickProxifyre,
    handleResetProxifyre,
    handleRefreshService,
    handleServiceAction,
    handleCheckUpdates,
    handleUpdateComponent,
  };
}

export type ComponentsManagerState = ReturnType<typeof useComponentsManager>;
