import { optionalModules } from "@modules/optional";
import { ArrowDown, ArrowRight, ArrowUp, LockSimple } from "@phosphor-icons/react";
import { useCallback, useMemo } from "react";
import { useConfig, useTraffic, useUi, useVpn } from "@/app/runtime";
import { formatBytes, formatSpeed } from "@/shared/lib/format";
import { useAsyncAction } from "@/shared/lib/useAsyncAction";
import { Switch } from "@/shared/ui/Switch";
import { Tooltip } from "@/shared/ui/Tooltip";
import { selectHomeAppRules } from "./dashboard-builders";

function LiveTrafficReadout() {
  const traffic = useTraffic();
  const totalSessionBytes = traffic.totalDownload + traffic.totalUpload;

  return (
    <div className="flex items-center gap-3.5 font-mono text-[12px] tabular-nums">
      <Tooltip content={`Получено за сессию: ${formatBytes(traffic.totalDownload)}`}>
        <span className="inline-flex items-center gap-1 text-[var(--text-primary)]">
          <ArrowDown weight="bold" className="h-3.5 w-3.5 text-[var(--accent)]" />
          <span className="font-medium">{formatSpeed(traffic.downBytesPerSec)}</span>
        </span>
      </Tooltip>

      <Tooltip content={`Отправлено за сессию: ${formatBytes(traffic.totalUpload)}`}>
        <span className="inline-flex items-center gap-1 text-[var(--text-secondary)]">
          <ArrowUp weight="bold" className="h-3.5 w-3.5 opacity-70" />
          <span>{formatSpeed(traffic.upBytesPerSec)}</span>
        </span>
      </Tooltip>

      <Tooltip content="Общий трафик за сессию">
        <span className="hidden text-[11px] text-[var(--text-muted)] sm:inline">{formatBytes(totalSessionBytes)}</span>
      </Tooltip>
    </div>
  );
}

export function TelemetryStrip() {
  const { setPage } = useUi();
  const { status, applyingChanges } = useVpn();
  const { settings, appRules, updateSettings } = useConfig();
  const { busy: ruDirectBusy, run: runRuDirect } = useAsyncAction();

  const dashboardWidgets = useMemo(() => optionalModules.filter((m) => Boolean(m.DashboardWidget)), []);
  const showKillSwitchBadge = useMemo(
    () => status.killSwitchActive && !selectHomeAppRules(appRules).some((rule) => rule.killSwitch),
    [appRules, status.killSwitchActive],
  );
  const handleToggleRuDirect = useCallback(
    (ruDirect: boolean) => void runRuDirect(() => updateSettings({ ruDirect })),
    [runRuDirect, updateSettings],
  );

  return (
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
              onChange={handleToggleRuDirect}
              size="md"
              tone="accent"
              ariaLabel="RU Direct"
            />
          </div>
        </Tooltip>

        {/* Optional feature module widgets */}
        {dashboardWidgets.map((mod) => (mod.DashboardWidget ? <mod.DashboardWidget key={mod.id} /> : null))}

        {showKillSwitchBadge && (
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
  );
}
