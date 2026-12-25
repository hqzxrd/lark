import { Infinity as InfinityIcon, Shield, ShieldWarning, X } from "@phosphor-icons/react";
import type { AppFolderScopeInfo } from "@/shared/api/types";
import { cn } from "@/shared/lib/format";
import { Switch } from "@/shared/ui/Switch";
import { Tooltip } from "@/shared/ui/Tooltip";
import { AppFolderScopeControl } from "./AppFolderScopeControl";
import type { MergedAppEntry } from "./AppRow";

interface AppRowActionsProps {
  entry: MergedAppEntry;
  displayName: string;
  busy: boolean;
  folderScope?: AppFolderScopeInfo | null;
  onToggleVpn: (entry: MergedAppEntry, next: boolean) => void;
  onToggleKillSwitch: (entry: MergedAppEntry, next: boolean) => void;
  onTogglePersistent: (entry: MergedAppEntry, next: boolean) => void;
  onToggleTcpOnly: (entry: MergedAppEntry, next: boolean) => void;
  onExpandToFolder?: (entry: MergedAppEntry, folderPath: string) => void;
  onNarrowToFile?: (entry: MergedAppEntry) => void;
  onRemoveRule?: (entry: MergedAppEntry) => void;
}

export function AppRowActions({
  entry,
  displayName,
  busy,
  folderScope,
  onToggleVpn,
  onToggleKillSwitch,
  onTogglePersistent,
  onToggleTcpOnly,
  onExpandToFolder,
  onNarrowToFile,
  onRemoveRule,
}: AppRowActionsProps) {
  return (
    <div className="flex shrink-0 items-center gap-1.5">
      <AppFolderScopeControl
        target={entry.target}
        primaryExecutablePath={entry.primaryExecutablePath}
        killSwitch={entry.killSwitch}
        busy={busy}
        folderScope={folderScope}
        onExpandToFolder={onExpandToFolder ? (folderPath) => onExpandToFolder(entry, folderPath) : undefined}
        onNarrowToFile={onNarrowToFile ? () => onNarrowToFile(entry) : undefined}
      />

      <Tooltip content="Только TCP — блокирует UDP/QUIC для приложения (обход проблем MTU и QUIC)">
        <button
          type="button"
          disabled={busy}
          onClick={() => onToggleTcpOnly(entry, !entry.tcpOnly)}
          className={cn(
            "inline-flex h-[24px] items-center justify-center rounded-md border px-1.5 font-mono text-[10.5px] font-medium leading-none transition-colors cursor-pointer",
            "disabled:opacity-45 disabled:pointer-events-none",
            entry.tcpOnly
              ? "border-[var(--status-warn)]/40 bg-[var(--status-warn)]/12 text-[var(--status-warn)]"
              : "border-transparent bg-transparent text-[var(--text-secondary)] opacity-75 hover:border-[var(--border)] hover:bg-[var(--surface-hover)] hover:text-[var(--text-primary)] hover:opacity-100",
          )}
        >
          TCP
        </button>
      </Tooltip>

      <div className="flex items-center gap-1">
        <Tooltip
          content={
            entry.killSwitch
              ? "Kill-Switch активен — прямой трафик заблокирован (строго PROXY поверх RU → Direct)"
              : "Per-App Kill-Switch — запретить прямой выход в сеть без VPN"
          }
        >
          <button
            type="button"
            disabled={busy}
            onClick={() => onToggleKillSwitch(entry, !entry.killSwitch)}
            aria-label="Kill-Switch"
            className={cn(
              "inline-flex h-7 w-7 items-center justify-center rounded-lg border transition-colors cursor-pointer",
              "disabled:opacity-45 disabled:pointer-events-none",
              entry.killSwitch
                ? "border-[var(--status-warn)]/40 bg-[var(--status-warn)]/12 text-[var(--status-warn)]"
                : "border-transparent text-[var(--text-secondary)] opacity-75 hover:border-[var(--border)] hover:bg-[var(--surface-hover)] hover:text-[var(--text-primary)] hover:opacity-100",
            )}
          >
            {entry.killSwitch ? (
              <ShieldWarning weight="duotone" className="h-4 w-4" />
            ) : (
              <Shield weight="duotone" className="h-4 w-4" />
            )}
          </button>
        </Tooltip>

        {entry.killSwitch && (
          <Tooltip
            content={
              entry.killSwitchPersistent
                ? "Persistent Kill-Switch включён — блокировка сохраняется даже при выключенном Lark"
                : "Включить Persistent Kill-Switch (блокировать даже при закрытом Lark)"
            }
          >
            <button
              type="button"
              disabled={busy}
              onClick={() => onTogglePersistent(entry, !entry.killSwitchPersistent)}
              aria-label="Persistent Kill-Switch"
              className={cn(
                "inline-flex h-6.5 w-6.5 items-center justify-center rounded-md border transition-colors cursor-pointer disabled:opacity-45 disabled:pointer-events-none",
                entry.killSwitchPersistent
                  ? "border-[var(--status-warn)]/45 bg-[var(--status-warn)]/18 text-[var(--status-warn)]"
                  : "border-[var(--border)] bg-[var(--surface-subtle)] text-[var(--text-muted)] hover:text-[var(--text-primary)]",
              )}
            >
              <InfinityIcon weight="bold" className="h-3.5 w-3.5" />
            </button>
          </Tooltip>
        )}
      </div>

      <div className="pl-1">
        <Switch
          checked={entry.enabled}
          onChange={(next) => onToggleVpn(entry, next)}
          disabled={busy}
          size="md"
          tone="accent"
          ariaLabel={`VPN для ${displayName}`}
        />
      </div>

      <div className="flex w-6.5 shrink-0 items-center justify-center">
        {entry.ruleId && !entry.isRunning && onRemoveRule && (
          <Tooltip content="Удалить правило">
            <button
              type="button"
              disabled={busy}
              onClick={() => onRemoveRule(entry)}
              aria-label="Удалить правило"
              className="inline-flex h-6.5 w-6.5 items-center justify-center rounded-md text-[var(--text-muted)] opacity-0 transition-all group-hover:opacity-100 focus-visible:opacity-100 hover:bg-[var(--status-danger)]/10 hover:text-[var(--status-danger)] cursor-pointer disabled:opacity-40 disabled:pointer-events-none"
            >
              <X weight="bold" className="h-3.5 w-3.5" />
            </button>
          </Tooltip>
        )}
      </div>
    </div>
  );
}
