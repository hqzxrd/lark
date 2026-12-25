/**
 * Reusable row for binary managed components (mihomo, ProxiFyre) with custom path picker and download progress.
 */

import { ArrowCounterClockwise, Check, DownloadSimple, FolderOpen } from "@phosphor-icons/react";
import type { ManagedComponentId } from "@/app/runtime";
import type { ComponentProgressEvent, ComponentVersionInfo } from "@/shared/api/types";
import { formatComponentProgressMessage, formatError } from "@/shared/i18n";
import { cn, formatBytes } from "@/shared/lib/format";
import { Badge } from "@/shared/ui/Badge";
import { Button } from "@/shared/ui/Button";
import { Tooltip } from "@/shared/ui/Tooltip";
import { formatVersionBadge } from "./useComponentsManager";

export interface BinaryComponentMeta {
  id: "mihomo" | "proxifyre";
  title: string;
  missingBadgeLabel: string;
  defaultPathLabel: string;
  resetTooltip: string;
  resetAriaLabel: string;
  pickTooltip: string;
  pickButtonLabel: string;
  installButtonLabel: string;
}

export function ComponentProgressBar({
  componentId,
  updatingComponent,
  progress,
}: {
  componentId: ManagedComponentId;
  updatingComponent: ManagedComponentId | null;
  progress: ComponentProgressEvent | null;
}) {
  if (updatingComponent !== componentId || !progress || progress.component !== componentId) {
    return null;
  }
  const total = progress.totalBytes;
  const dl = progress.downloadedBytes;
  const pct = total && total > 0 ? Math.min(100, Math.round((dl / total) * 100)) : null;

  return (
    <div className="space-y-1.5 pt-2">
      <div className="flex items-center justify-between gap-2 text-[11px] text-[var(--text-secondary)]">
        <span className="truncate">{formatComponentProgressMessage(progress)}</span>
        {dl > 0 && (
          <span className="shrink-0 font-mono tabular-nums text-[var(--text-muted)]">
            {total ? `${formatBytes(dl)} / ${formatBytes(total)} (${pct}%)` : formatBytes(dl)}
          </span>
        )}
      </div>
      <div className="h-1 w-full overflow-hidden rounded-full bg-[var(--surface-subtle)]">
        <div
          className={cn(
            "h-full rounded-full bg-[var(--accent)] transition-all duration-150",
            pct === null && "w-1/3 animate-pulse",
          )}
          style={pct !== null ? { width: `${pct}%` } : undefined}
        />
      </div>
    </div>
  );
}

function BinaryUpdateBadge({ info }: { info: ComponentVersionInfo | null }) {
  if (!info?.latestVersion) return null;
  if (info.updateAvailable) {
    return (
      <Badge tone="ok" mono>
        → {formatVersionBadge(info.latestVersion)}
      </Badge>
    );
  }
  return (
    <Badge tone="ok">
      <Check className="h-2.5 w-2.5" />
      Актуально
    </Badge>
  );
}

interface BinaryComponentRowProps {
  meta: BinaryComponentMeta;
  versionLabel: string | null;
  info: ComponentVersionInfo | null;
  customPath: string | null;
  pickingThis: boolean;
  pathLocked: boolean;
  updatingComponent: ManagedComponentId | null;
  progress: ComponentProgressEvent | null;
  updateLocked: boolean;
  onResetPath: () => void;
  onPickPath: () => void;
  onUpdate: () => void;
}

export function BinaryComponentRow({
  meta,
  versionLabel,
  info,
  customPath,
  pickingThis,
  pathLocked,
  updatingComponent,
  progress,
  updateLocked,
  onResetPath,
  onPickPath,
  onUpdate,
}: BinaryComponentRowProps) {
  const highlightPrimary = !versionLabel || Boolean(info?.updateAvailable);

  return (
    <div className="px-3.5 py-3">
      <div className="flex items-center justify-between gap-3">
        <div className="min-w-0 flex-1 space-y-0.5">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-[12.5px] font-medium text-[var(--text-primary)]">{meta.title}</span>
            {versionLabel ? (
              <Badge tone="neutral" mono>
                {versionLabel}
              </Badge>
            ) : (
              <Badge tone="warn">{meta.missingBadgeLabel}</Badge>
            )}
            <BinaryUpdateBadge info={info} />
          </div>
          <div className="truncate font-mono text-[11px] text-[var(--text-muted)]">
            {customPath ?? meta.defaultPathLabel}
          </div>
          {info?.error && <div className="text-[11px] text-[var(--status-warn)]">{formatError(info.error)}</div>}
        </div>

        <div className="flex shrink-0 items-center gap-1.5">
          {customPath && (
            <Tooltip content={meta.resetTooltip}>
              <Button
                variant="ghost"
                size="icon"
                disabled={pathLocked}
                onClick={onResetPath}
                aria-label={meta.resetAriaLabel}
              >
                <ArrowCounterClockwise weight="bold" className="h-3.5 w-3.5" />
              </Button>
            </Tooltip>
          )}
          <Tooltip content={meta.pickTooltip}>
            <Button variant="secondary" size="xs" loading={pickingThis} disabled={pathLocked} onClick={onPickPath}>
              <FolderOpen weight="duotone" className="h-3.5 w-3.5" />
              {meta.pickButtonLabel}
            </Button>
          </Tooltip>
          <Button
            variant={highlightPrimary ? "primary" : "secondary"}
            size="xs"
            loading={updatingComponent === meta.id}
            disabled={updateLocked}
            onClick={onUpdate}
          >
            <DownloadSimple weight="bold" className="h-3 w-3" />
            {versionLabel ? "Обновить" : meta.installButtonLabel}
          </Button>
        </div>
      </div>
      <ComponentProgressBar componentId={meta.id} updatingComponent={updatingComponent} progress={progress} />
    </div>
  );
}
