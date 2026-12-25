/**
 * Memoized application row displaying process state, target scope, and quick routing toggles.
 * Custom comparator prevents re-renders from unrelated rows during list updates.
 */

import { ArrowsClockwise, LockSimple } from "@phosphor-icons/react";
import { memo } from "react";
import type { AppFolderScopeInfo, AppTarget } from "@/shared/api/types";
import { cn, formatTargetKind, formatTargetSummary, getAppTargetKey } from "@/shared/lib/format";
import { AppAvatar } from "@/shared/ui/AppAvatar";
import { Tooltip } from "@/shared/ui/Tooltip";
import { AppRowActions } from "./AppRowActions";

export interface MergedAppEntry {
  key: string;
  ruleId: string | null;
  displayName: string;
  target: AppTarget;
  primaryExecutablePath?: string | null;
  iconDataUrl: string | null;
  isRunning: boolean;
  hasActiveSockets: boolean;
  needsRestart?: boolean;
  isElevatedOrProtected: boolean;
  enabled: boolean;
  killSwitch: boolean;
  killSwitchPersistent: boolean;
  tcpOnly: boolean;
  pinned: boolean;
}

interface AppRowProps {
  entry: MergedAppEntry;
  busy?: boolean;
  folderScope?: AppFolderScopeInfo | null;
  onToggleVpn: (entry: MergedAppEntry, next: boolean) => void;
  onToggleKillSwitch: (entry: MergedAppEntry, next: boolean) => void;
  onTogglePersistent: (entry: MergedAppEntry, next: boolean) => void;
  onToggleTcpOnly: (entry: MergedAppEntry, next: boolean) => void;
  onExpandToFolder?: (entry: MergedAppEntry, folderPath: string) => void;
  onNarrowToFile?: (entry: MergedAppEntry) => void;
  onRemoveRule?: (entry: MergedAppEntry) => void;
}

function areFolderScopesEqual(
  a: AppFolderScopeInfo | null | undefined,
  b: AppFolderScopeInfo | null | undefined,
): boolean {
  if (a === b) return true;
  if (!a || !b) return false;
  return (
    a.appId === b.appId &&
    a.folderPath === b.folderPath &&
    a.totalExecutables === b.totalExecutables &&
    a.siblingExecutables.length === b.siblingExecutables.length &&
    a.siblingExecutables.every((item, idx) => item === b.siblingExecutables[idx])
  );
}

const ENTRY_PRIMITIVE_KEYS = [
  "key",
  "ruleId",
  "displayName",
  "primaryExecutablePath",
  "iconDataUrl",
  "isRunning",
  "hasActiveSockets",
  "isElevatedOrProtected",
  "enabled",
  "killSwitch",
  "killSwitchPersistent",
  "tcpOnly",
  "pinned",
] as const satisfies ReadonlyArray<keyof MergedAppEntry>;

const CALLBACK_PROP_KEYS = [
  "onToggleVpn",
  "onToggleKillSwitch",
  "onTogglePersistent",
  "onToggleTcpOnly",
  "onExpandToFolder",
  "onNarrowToFile",
  "onRemoveRule",
] as const satisfies ReadonlyArray<keyof AppRowProps>;

function areEntriesEqual(a: MergedAppEntry, b: MergedAppEntry): boolean {
  if (a === b) return true;
  if (Boolean(a.needsRestart) !== Boolean(b.needsRestart)) return false;
  if (ENTRY_PRIMITIVE_KEYS.some((key) => a[key] !== b[key])) return false;
  return (
    getAppTargetKey(a.target) === getAppTargetKey(b.target) &&
    formatTargetSummary(a.target) === formatTargetSummary(b.target)
  );
}

function areAppRowPropsEqual(prev: AppRowProps, next: AppRowProps): boolean {
  if (Boolean(prev.busy) !== Boolean(next.busy)) return false;
  if (CALLBACK_PROP_KEYS.some((key) => prev[key] !== next[key])) return false;
  if (!areFolderScopesEqual(prev.folderScope, next.folderScope)) return false;
  return areEntriesEqual(prev.entry, next.entry);
}

export const AppRow = memo(function AppRow({
  entry,
  busy = false,
  folderScope = null,
  onToggleVpn,
  onToggleKillSwitch,
  onTogglePersistent,
  onToggleTcpOnly,
  onExpandToFolder,
  onNarrowToFile,
  onRemoveRule,
}: AppRowProps) {
  const targetSummary = formatTargetSummary(entry.target);
  const targetKind = formatTargetKind(entry.target);
  const displayName = entry.displayName || targetSummary || "Приложение";
  const showSocketWarn = Boolean(entry.needsRestart) && entry.isRunning && entry.hasActiveSockets && entry.enabled;

  return (
    <div
      className={cn(
        "group flex items-center justify-between gap-3 rounded-xl border px-3 py-2.5 transition-colors duration-120",
        entry.enabled
          ? "border-[var(--border-strong)] bg-[var(--surface)]"
          : "border-[var(--border)] bg-[var(--surface)]/65 hover:bg-[var(--surface-hover)]",
        !entry.isRunning && !entry.enabled && "opacity-75",
      )}
    >
      <div className="flex min-w-0 items-center gap-3">
        <AppAvatar
          name={displayName}
          src={entry.iconDataUrl}
          sizeClass="h-7.5 w-7.5 rounded-lg"
          imgClassName="h-7.5 w-7.5 rounded-lg"
          textClassName="text-[11px]"
        />

        <div className="min-w-0">
          <div className="flex items-center gap-1.5">
            <Tooltip
              className="min-w-0"
              content={
                <div className="space-y-0.5">
                  <div className="text-[10.5px] font-medium uppercase tracking-wide opacity-65">{targetKind}</div>
                  <div className="break-all font-mono text-[11px]">{targetSummary || displayName}</div>
                </div>
              }
            >
              <span className={cn("truncate text-[13px] text-[var(--text-primary)]", entry.enabled && "font-medium")}>
                {displayName}
              </span>
            </Tooltip>

            {showSocketWarn && (
              <Tooltip content="Обнаружены открытые сокеты — перезапустите приложение, чтобы перевести существующие соединения в VPN">
                <ArrowsClockwise weight="bold" className="h-3.5 w-3.5 shrink-0 text-[var(--status-warn)]" />
              </Tooltip>
            )}

            {entry.isElevatedOrProtected && (
              <Tooltip content="Повышенный или защищённый процесс Windows">
                <LockSimple weight="duotone" className="h-3.5 w-3.5 shrink-0 text-[var(--text-muted)]" />
              </Tooltip>
            )}

            {!entry.isRunning && <span className="shrink-0 text-[10.5px] text-[var(--text-muted)]">не запущен</span>}
          </div>

          <div className="truncate font-mono text-[11px] text-[var(--text-muted)]">{targetSummary}</div>
        </div>
      </div>

      <AppRowActions
        entry={entry}
        displayName={displayName}
        busy={busy}
        folderScope={folderScope}
        onToggleVpn={onToggleVpn}
        onToggleKillSwitch={onToggleKillSwitch}
        onTogglePersistent={onTogglePersistent}
        onToggleTcpOnly={onToggleTcpOnly}
        onExpandToFolder={onExpandToFolder}
        onNarrowToFile={onNarrowToFile}
        onRemoveRule={onRemoveRule}
      />
    </div>
  );
}, areAppRowPropsEqual);
