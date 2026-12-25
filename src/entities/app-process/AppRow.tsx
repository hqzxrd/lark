import { memo, useEffect, useState } from "react";
import {
  ArrowsClockwise,
  FolderOpen,
  Infinity as InfinityIcon,
  LockSimple,
  Shield,
  ShieldWarning,
  X,
} from "@phosphor-icons/react";
import type { AppFolderScopeInfo, AppTarget } from "@/shared/api/types";
import {
  cn,
  formatTargetKind,
  formatTargetSummary,
  getAppTargetKey,
  getInitials,
} from "@/shared/lib/format";
import { Switch } from "@/shared/ui/Switch";
import { Tooltip } from "@/shared/ui/Tooltip";

type LegacyMsixTarget = {
  kind: "msixPackageFamily";
  packageFamilyName?: string;
  package_family_name?: string;
};

function safeFormatTargetSummary(target: AppTarget | null | undefined): string {
  if (!target || typeof target !== "object") return "";
  if (target.kind === "msixPackageFamily") {
    const msix = target as LegacyMsixTarget;
    return String(msix.packageFamilyName ?? msix.package_family_name ?? "");
  }
  const summary = formatTargetSummary(target);
  return typeof summary === "string" ? summary : "";
}

function safeFormatTargetKind(target: AppTarget | null | undefined): string {
  if (!target || typeof target !== "object") return "Приложение";
  const kind = formatTargetKind(target);
  return typeof kind === "string" ? kind : "Приложение";
}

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
  b: AppFolderScopeInfo | null | undefined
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

function areAppRowPropsEqual(prev: AppRowProps, next: AppRowProps): boolean {
  if (
    Boolean(prev.busy) !== Boolean(next.busy) ||
    prev.onToggleVpn !== next.onToggleVpn ||
    prev.onToggleKillSwitch !== next.onToggleKillSwitch ||
    prev.onTogglePersistent !== next.onTogglePersistent ||
    prev.onToggleTcpOnly !== next.onToggleTcpOnly ||
    prev.onExpandToFolder !== next.onExpandToFolder ||
    prev.onNarrowToFile !== next.onNarrowToFile ||
    prev.onRemoveRule !== next.onRemoveRule ||
    !areFolderScopesEqual(prev.folderScope, next.folderScope)
  ) {
    return false;
  }
  const a = prev.entry;
  const b = next.entry;
  if (a === b) return true;
  return (
    a.key === b.key &&
    a.ruleId === b.ruleId &&
    a.displayName === b.displayName &&
    a.primaryExecutablePath === b.primaryExecutablePath &&
    a.iconDataUrl === b.iconDataUrl &&
    a.isRunning === b.isRunning &&
    a.hasActiveSockets === b.hasActiveSockets &&
    Boolean(a.needsRestart) === Boolean(b.needsRestart) &&
    a.isElevatedOrProtected === b.isElevatedOrProtected &&
    a.enabled === b.enabled &&
    a.killSwitch === b.killSwitch &&
    a.killSwitchPersistent === b.killSwitchPersistent &&
    a.tcpOnly === b.tcpOnly &&
    a.pinned === b.pinned &&
    getAppTargetKey(a.target) === getAppTargetKey(b.target) &&
    safeFormatTargetSummary(a.target) === safeFormatTargetSummary(b.target)
  );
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
  const [iconFailed, setIconFailed] = useState(false);

  useEffect(() => {
    setIconFailed(false);
  }, [entry.iconDataUrl]);

  const targetSummary = safeFormatTargetSummary(entry.target);
  const targetKind = safeFormatTargetKind(entry.target);
  const displayName = entry.displayName || targetSummary || "Приложение";
  const showSocketWarn =
    Boolean(entry.needsRestart) &&
    entry.isRunning &&
    entry.hasActiveSockets &&
    entry.enabled;

  return (
    <div
      className={cn(
        "group flex items-center justify-between gap-3 rounded-xl border px-3 py-2.5 transition-colors duration-120",
        entry.enabled
          ? "border-[var(--border-strong)] bg-[var(--surface)]"
          : "border-[var(--border)] bg-[var(--surface)]/65 hover:bg-[var(--surface-hover)]",
        !entry.isRunning && !entry.enabled && "opacity-75"
      )}
    >
      {/* Left: icon + name + status indicators */}
      <div className="flex min-w-0 items-center gap-3">
        <div className="relative h-7.5 w-7.5 shrink-0">
          {entry.iconDataUrl && !iconFailed ? (
            <img
              src={entry.iconDataUrl}
              alt=""
              loading="lazy"
              decoding="async"
              onError={() => setIconFailed(true)}
              className="h-7.5 w-7.5 rounded-lg object-contain"
              draggable={false}
            />
          ) : (
            <div className="flex h-7.5 w-7.5 items-center justify-center rounded-lg border border-[var(--border)] bg-[var(--surface-hover)] text-[11px] font-medium tracking-tight text-[var(--text-secondary)]">
              {getInitials(displayName)}
            </div>
          )}
        </div>

        <div className="min-w-0">
          <div className="flex items-center gap-1.5">
            <Tooltip
              className="min-w-0"
              content={
                <div className="space-y-0.5">
                  <div className="text-[10.5px] font-medium uppercase tracking-wide opacity-65">
                    {targetKind}
                  </div>
                  <div className="break-all font-mono text-[11px]">
                    {targetSummary || displayName}
                  </div>
                </div>
              }
            >
              <span
                className={cn(
                  "truncate text-[13px]",
                  entry.enabled
                    ? "font-medium text-[var(--text-primary)]"
                    : "text-[var(--text-primary)]"
                )}
              >
                {displayName}
              </span>
            </Tooltip>

            {showSocketWarn && (
              <Tooltip content="Обнаружены открытые сокеты — перезапустите приложение, чтобы перевести существующие соединения в VPN">
                <ArrowsClockwise
                  weight="bold"
                  className="h-3.5 w-3.5 shrink-0 text-[var(--status-warn)]"
                />
              </Tooltip>
            )}

            {entry.isElevatedOrProtected && (
              <Tooltip content="Повышенный или защищённый процесс Windows">
                <LockSimple
                  weight="duotone"
                  className="h-3.5 w-3.5 shrink-0 text-[var(--text-muted)]"
                />
              </Tooltip>
            )}

            {!entry.isRunning && (
              <span className="shrink-0 text-[10.5px] text-[var(--text-muted)]">
                не запущен
              </span>
            )}
          </div>

          <div className="truncate font-mono text-[11px] text-[var(--text-muted)]">
            {targetSummary}
          </div>
        </div>
      </div>

      {/* Right: File/Folder scope, TCP-only, Kill-Switch (+ persistent), VPN toggle, optional delete */}
      <div className="flex shrink-0 items-center gap-1.5">
        {entry.target.kind === "exactPath" &&
          folderScope &&
          onExpandToFolder && (
            <Tooltip
              content={
                <div className="space-y-1">
                  <div>
                    {folderScope.siblingExecutables.length > 0
                      ? `Сейчас выбран один .exe. В папке приложения ещё ${folderScope.siblingExecutables.length} .exe — нажмите, чтобы охватить всю папку:`
                      : "Сейчас выбран один .exe — нажмите, чтобы охватить всю папку приложения:"}
                  </div>
                  <div className="break-all font-mono text-[10.5px] opacity-80">
                    {folderScope.folderPath}
                  </div>
                  {folderScope.siblingExecutables.length > 0 && (
                    <div className="font-mono text-[10.5px] opacity-75">
                      {folderScope.siblingExecutables.slice(0, 5).join(", ")}
                      {folderScope.siblingExecutables.length > 5
                        ? ` +${folderScope.siblingExecutables.length - 5}`
                        : ""}
                    </div>
                  )}
                </div>
              }
            >
              <button
                type="button"
                disabled={busy}
                onClick={() =>
                  onExpandToFolder(entry, folderScope.folderPath)
                }
                className={cn(
                  "inline-flex h-[24px] items-center gap-1 rounded-md border px-1.5 text-[10.5px] font-medium leading-none transition-colors cursor-pointer",
                  "disabled:opacity-45 disabled:pointer-events-none",
                  entry.killSwitch && folderScope.siblingExecutables.length > 0
                    ? "border-[var(--status-warn)]/45 bg-[var(--status-warn)]/12 text-[var(--status-warn)] hover:bg-[var(--status-warn)]/20"
                    : "border-transparent bg-transparent text-[var(--text-secondary)] opacity-75 hover:border-[var(--border)] hover:bg-[var(--surface-hover)] hover:text-[var(--text-primary)] hover:opacity-100"
                )}
              >
                <FolderOpen weight="duotone" className="h-3 w-3 shrink-0" />
                <span>
                  {entry.killSwitch && folderScope.siblingExecutables.length > 0
                    ? `+${folderScope.siblingExecutables.length} .exe`
                    : "Папка"}
                </span>
              </button>
            </Tooltip>
          )}

        {entry.target.kind === "pathPrefix" &&
          entry.primaryExecutablePath &&
          onNarrowToFile && (
            <Tooltip
              content={
                <div className="space-y-1">
                  <div>
                    Охвачена вся папка приложения (включая дочерние .exe).
                    Нажмите, чтобы сузить до одного файла:
                  </div>
                  <div className="break-all font-mono text-[10.5px] opacity-80">
                    {entry.primaryExecutablePath}
                  </div>
                </div>
              }
            >
              <button
                type="button"
                disabled={busy}
                onClick={() => onNarrowToFile(entry)}
                className={cn(
                  "inline-flex h-[24px] items-center gap-1 rounded-md border px-1.5 text-[10.5px] font-medium leading-none transition-colors cursor-pointer",
                  "disabled:opacity-45 disabled:pointer-events-none",
                  "border-[var(--accent)]/35 bg-[var(--accent)]/10 text-[var(--accent)] hover:bg-[var(--accent)]/18"
                )}
              >
                <FolderOpen weight="duotone" className="h-3 w-3 shrink-0" />
                <span>Папка</span>
              </button>
            </Tooltip>
          )}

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
                : "border-transparent bg-transparent text-[var(--text-secondary)] opacity-75 hover:border-[var(--border)] hover:bg-[var(--surface-hover)] hover:text-[var(--text-primary)] hover:opacity-100"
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
                  : "border-transparent text-[var(--text-secondary)] opacity-75 hover:border-[var(--border)] hover:bg-[var(--surface-hover)] hover:text-[var(--text-primary)] hover:opacity-100"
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
                onClick={() =>
                  onTogglePersistent(entry, !entry.killSwitchPersistent)
                }
                aria-label="Persistent Kill-Switch"
                className={cn(
                  "inline-flex h-6.5 w-6.5 items-center justify-center rounded-md border transition-colors cursor-pointer disabled:opacity-45 disabled:pointer-events-none",
                  entry.killSwitchPersistent
                    ? "border-[var(--status-warn)]/45 bg-[var(--status-warn)]/18 text-[var(--status-warn)]"
                    : "border-[var(--border)] bg-[var(--surface-subtle)] text-[var(--text-muted)] hover:text-[var(--text-primary)]"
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
    </div>
  );
}, areAppRowPropsEqual);
