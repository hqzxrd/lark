import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { type PageId, useConfig, useUi, useVpn } from "@/app/runtime";
import { PowerControl } from "@/features/toggle-vpn/PowerControl";
import type { AppRule } from "@/shared/api/types";
import { formatError } from "@/shared/i18n";
import { cn } from "@/shared/lib/format";
import { useIsMountedRef } from "@/shared/lib/useIsMountedRef";
import { resolveActiveProfile } from "./dashboard-builders";
import { ServerPickerNode } from "./ServerPickerNode";

const MAX_PREVIEW_ACTIVE_APPS = 3;
const SERVER_FLASH_DURATION_MS = 460;

function getRailColor(beamActive: boolean, isDegraded: boolean): string {
  if (!beamActive) return "var(--border-strong)";
  if (isDegraded) {
    return "color-mix(in srgb, var(--status-warn) 28%, transparent)";
  }
  return "var(--accent-soft)";
}

function formatActiveAppsPreview(activeApps: AppRule[]): string {
  if (activeApps.length === 0) return "Выбрать приложения";
  const head = activeApps
    .slice(0, MAX_PREVIEW_ACTIVE_APPS)
    .map((a) => a.displayName)
    .join(", ");
  return activeApps.length > MAX_PREVIEW_ACTIVE_APPS ? `${head} +${activeApps.length - MAX_PREVIEW_ACTIVE_APPS}` : head;
}

function BeamConnector({
  beamActive,
  beamColor,
  railColor,
  delayed = false,
}: {
  beamActive: boolean;
  beamColor: string;
  railColor: string;
  delayed?: boolean;
}) {
  return (
    <div className="hidden w-12 shrink-0 items-center justify-center px-1.5 sm:flex">
      <svg aria-hidden="true" className="h-4 w-full overflow-visible" viewBox="0 0 48 16" preserveAspectRatio="none">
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
            className={delayed ? "lark-beam-packet-delayed" : "lark-beam-packet"}
          />
        )}
      </svg>
    </div>
  );
}

function AppsSummaryNode({
  activeApps,
  appsTickKey,
  onNavigate,
}: {
  activeApps: AppRule[];
  appsTickKey: number;
  onNavigate: (page: PageId) => void;
}) {
  return (
    <button
      type="button"
      onClick={() => onNavigate("apps")}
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
          appsTickKey > 0 && "lark-tick-pop",
        )}
      >
        Приложений: {activeApps.length}
      </div>
      <div className="mt-0.5 truncate text-[12px] text-[var(--text-secondary)]">
        {formatActiveAppsPreview(activeApps)}
      </div>
    </button>
  );
}

export function RouteFlowSection() {
  const { loading, setPage } = useUi();
  const { status, togglingVpn, vpnAction, switchingProfileId, toggleVpn, switchProfile } = useVpn();
  const { settings, profiles, appRules } = useConfig();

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

  const isConnected = status.state === "connected";
  const isDegraded = status.state === "degraded";
  const isDisconnecting = vpnAction === "disconnecting";
  const beamActive = !isDisconnecting && (isConnected || isDegraded) && activeApps.length > 0;
  const beamColor = isDegraded ? "var(--status-warn)" : "var(--accent)";
  const railColor = getRailColor(beamActive, isDegraded);

  return (
    <div className="flex flex-col items-stretch gap-3 pb-5 sm:flex-row sm:items-center sm:gap-0">
      <AppsSummaryNode activeApps={activeApps} appsTickKey={appsTickKey} onNavigate={setPage} />

      <BeamConnector beamActive={beamActive} beamColor={beamColor} railColor={railColor} />

      <PowerControl
        state={status.state}
        disabled={togglingVpn || switchingProfileId !== null}
        busyAction={vpnAction}
        lastError={status.lastError ? formatError(status.lastError) : null}
        onToggle={() => void toggleVpn()}
      />

      <BeamConnector beamActive={beamActive} beamColor={beamColor} railColor={railColor} delayed />

      <ServerPickerNode
        profiles={profiles}
        activeProfile={activeProfile}
        serverFlashing={serverFlashing}
        pickerDisabled={switchingProfileId !== null || togglingVpn}
        onSelectProfile={(profileId) => void handleSelectProfile(profileId)}
        onNavigate={setPage}
      />
    </div>
  );
}
