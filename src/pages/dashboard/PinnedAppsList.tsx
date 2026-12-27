import { ArrowRight, ArrowsClockwise, Infinity as InfinityIcon, LockSimple } from "@phosphor-icons/react";
import { useCallback, useMemo } from "react";
import { useConfig, useUi, useVpn } from "@/app/runtime";
import type { AppRule } from "@/shared/api/types";
import { getRuleBusyKey } from "@/shared/lib/app-matching";
import { cn, isVpnActiveState } from "@/shared/lib/format";
import { AppAvatar } from "@/shared/ui/AppAvatar";
import { Badge } from "@/shared/ui/Badge";
import { Button } from "@/shared/ui/Button";
import { Switch } from "@/shared/ui/Switch";
import { Tooltip } from "@/shared/ui/Tooltip";
import { buildHomeApps, type HomeAppItem } from "./dashboard-builders";
import { useDashboardProcesses } from "./useDashboardProcesses";

function AppRuleStatusBadges({ rule }: { rule: AppRule }) {
  return (
    <>
      {rule.enabled && rule.tcpOnly && (
        <Tooltip content="Только TCP — UDP/QUIC для приложения заблокирован">
          <Badge tone="neutral" mono>
            TCP
          </Badge>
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
          <Badge tone="neutral" mono>
            <LockSimple weight="duotone" className="h-[11px] w-[11px] shrink-0" />
            <span>Kill-Switch</span>
            {rule.killSwitchPersistent && <InfinityIcon weight="bold" className="h-3 w-3 shrink-0 opacity-85" />}
          </Badge>
        </Tooltip>
      )}
    </>
  );
}

interface PinnedAppRowProps {
  item: HomeAppItem;
  busy: boolean;
  showSockets: boolean;
  runningProcessesLoaded: boolean;
  onToggle: (rule: AppRule, next: boolean) => void;
}

function PinnedAppRow({ item, busy, showSockets, runningProcessesLoaded, onToggle }: PinnedAppRowProps) {
  const { rule, isRunning, iconDataUrl } = item;

  return (
    <div
      className={cn(
        "flex items-center justify-between gap-2 px-3.5 py-2.5 text-[12.5px] transition-colors hover:bg-[var(--surface-hover)] first:rounded-t-xl last:rounded-b-xl",
        !isRunning && "opacity-75",
      )}
    >
      <div className="flex min-w-0 items-center gap-2.5">
        <AppAvatar
          name={rule.displayName}
          src={iconDataUrl}
          sizeClass="h-6 w-6 rounded-md"
          imgClassName="h-6 w-6 rounded-md"
          textClassName="text-[10.5px]"
        />

        <span
          className={cn(
            "truncate transition-colors duration-150",
            rule.enabled ? "font-medium text-[var(--text-primary)]" : "text-[var(--text-secondary)]",
          )}
        >
          {rule.displayName}
        </span>

        {showSockets && (
          <Tooltip content={`Есть открытые соединения — перезапустите ${rule.displayName}, чтобы перевести их в VPN`}>
            <ArrowsClockwise weight="bold" className="h-3.5 w-3.5 shrink-0 text-[var(--status-warn)]" />
          </Tooltip>
        )}

        {runningProcessesLoaded && !isRunning && (
          <span className="shrink-0 text-[11px] text-[var(--text-muted)]">не запущен</span>
        )}
      </div>

      <div className="flex shrink-0 items-center gap-1.5">
        <AppRuleStatusBadges rule={rule} />
        <Switch
          checked={rule.enabled}
          disabled={busy}
          onChange={(next) => onToggle(rule, next)}
          size="md"
          tone="accent"
          ariaLabel={`VPN для ${rule.displayName}`}
          className="ml-0.5"
        />
      </div>
    </div>
  );
}

export function PinnedAppsList() {
  const { setPage } = useUi();
  const { status } = useVpn();
  const { appRules, busyAppKeys, restartHintKeys, saveAppRuleOptimistic, reportRunningProcesses } = useConfig();

  const runningProcesses = useDashboardProcesses(appRules.length > 0, status.state, reportRunningProcesses);
  const homeApps = useMemo(() => buildHomeApps(appRules, runningProcesses), [appRules, runningProcesses]);
  const isTunnelActive = isVpnActiveState(status.state);
  const runningProcessesLoaded = runningProcesses !== null;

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

  return (
    <section className="space-y-2.5">
      <div className="flex items-center justify-between px-0.5 text-[12px]">
        <span className="font-medium text-[var(--text-secondary)]">Закреплённые приложения</span>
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
          <span className="text-[var(--text-secondary)]">Выберите приложения, которые должны идти через VPN</span>
          <Button variant="primary" size="sm" onClick={() => setPage("apps")}>
            Выбрать приложения
          </Button>
        </div>
      ) : (
        <div className="divide-y divide-[var(--border)] rounded-xl border border-[var(--border)] bg-[var(--surface)]">
          {homeApps.map((item) => {
            const busyKey = getRuleBusyKey(item.rule);
            const showSockets =
              isTunnelActive &&
              restartHintKeys.has(busyKey) &&
              item.isRunning &&
              item.hasOpenSockets &&
              item.rule.enabled;

            return (
              <PinnedAppRow
                key={item.rule.id}
                item={item}
                busy={busyAppKeys.has(busyKey)}
                showSockets={showSockets}
                runningProcessesLoaded={runningProcessesLoaded}
                onToggle={handleToggleHomeApp}
              />
            );
          })}
        </div>
      )}
    </section>
  );
}
