import {
  Check,
  CircleNotch,
  FileCode,
  Gauge,
  Trash,
} from "@phosphor-icons/react";
import type { Profile } from "@/shared/api/types";
import {
  cn,
  formatHostPort,
  formatLatency,
  formatProfileProtocol,
  getLatencyTone,
} from "@/shared/lib/format";
import { Badge } from "@/shared/ui/Badge";
import { Tooltip } from "@/shared/ui/Tooltip";

interface ProfileCardProps {
  profile: Profile;
  active: boolean;
  connected: boolean;
  testing: boolean;
  switching: boolean;
  deleting?: boolean;
  selectDisabled?: boolean;
  onSelect: (profileId: string) => void;
  onTestDelay: (profileId: string) => void;
  onEditYaml: (profile: Profile) => void;
  onDelete: (profile: Profile) => void;
}

export function ProfileCard({
  profile,
  active,
  connected,
  testing,
  switching,
  deleting = false,
  selectDisabled = false,
  onSelect,
  onTestDelay,
  onEditYaml,
  onDelete,
}: ProfileCardProps) {
  const latencyTone = getLatencyTone(profile.latencyMs);

  return (
    <div
      role="button"
      tabIndex={0}
      aria-disabled={selectDisabled || deleting}
      onClick={() => {
        if (!selectDisabled && !deleting) onSelect(profile.id);
      }}
      onKeyDown={(e) => {
        if (e.target !== e.currentTarget) return;
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          if (!selectDisabled && !deleting) onSelect(profile.id);
        }
      }}
      className={cn(
        "group relative flex items-center justify-between gap-3 rounded-xl border px-3.5 py-3 transition-colors duration-120",
        selectDisabled || deleting ? "cursor-default" : "cursor-pointer",
        deleting && "opacity-55",
        active
          ? connected
            ? "border-[var(--accent)]/45 bg-[var(--surface)]"
            : "border-[var(--border-strong)] bg-[var(--surface)]"
          : "border-[var(--border)] bg-[var(--surface)]/70 hover:border-[var(--border-strong)] hover:bg-[var(--surface-hover)]"
      )}
    >
      <div className="flex min-w-0 items-center gap-3">
        <div
          className={cn(
            "flex h-5 w-5 shrink-0 items-center justify-center rounded-full border transition-colors",
            active
              ? connected
                ? "border-[var(--accent)] bg-[var(--accent)] text-[var(--accent-fg)]"
                : "border-[var(--accent)]/60 bg-[var(--accent-soft)] text-[var(--accent)]"
              : "border-[var(--border-strong)] bg-transparent text-transparent group-hover:border-[var(--text-muted)]"
          )}
        >
          {switching ? (
            <CircleNotch weight="bold" className="h-3 w-3 animate-spin" />
          ) : (
            <Check weight="bold" className="h-3 w-3" />
          )}
        </div>

        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <span className="truncate text-[13.5px] font-medium text-[var(--text-primary)]">
              {profile.name}
            </span>
            <Badge tone="neutral" mono>
              {formatProfileProtocol(profile)}
            </Badge>
            {profile.supportsIpv6 && (
              <Tooltip content="Сервер поддерживает IPv6">
                <Badge tone="neutral" mono>
                  IPv6
                </Badge>
              </Tooltip>
            )}
          </div>
          <div className="mt-0.5 flex items-center gap-2 font-mono text-[11.5px] text-[var(--text-secondary)]">
            <span className="truncate">
              {formatHostPort(profile.server, profile.port)}
            </span>
            {profile.sourceFormat && (
              <span className="shrink-0 whitespace-nowrap text-[10.5px] uppercase text-[var(--text-muted)]">
                · {profile.sourceFormat}
              </span>
            )}
          </div>
        </div>
      </div>

      <div
        className="flex shrink-0 items-center gap-1.5"
        onClick={(e) => e.stopPropagation()}
      >
        <Tooltip content="Проверить задержку">
          <button
            type="button"
            disabled={testing || deleting}
            onClick={() => onTestDelay(profile.id)}
            className={cn(
              "inline-flex h-7 min-w-[60px] items-center justify-center gap-1 rounded-lg border px-2 font-mono text-[11.5px] tabular-nums transition-colors cursor-pointer disabled:opacity-45 disabled:pointer-events-none",
              "border-[var(--border)] bg-[var(--surface-subtle)] hover:bg-[var(--surface-hover)]",
              latencyTone === "ok" && "text-[var(--status-ok)]",
              latencyTone === "warn" && "text-[var(--status-warn)]",
              latencyTone === "danger" && "text-[var(--status-danger)]",
              latencyTone === "neutral" && "text-[var(--text-secondary)]"
            )}
          >
            {testing ? (
              <CircleNotch weight="bold" className="h-3 w-3 animate-spin" />
            ) : (
              <>
                <Gauge weight="duotone" className="h-3.5 w-3.5 opacity-75" />
                {formatLatency(profile.latencyMs)}
              </>
            )}
          </button>
        </Tooltip>

        <Tooltip content="Редактировать YAML">
          <button
            type="button"
            disabled={deleting}
            onClick={() => onEditYaml(profile)}
            aria-label="Редактировать YAML"
            className="inline-flex h-7 w-7 items-center justify-center rounded-lg text-[var(--text-secondary)] transition-colors hover:bg-[var(--surface-hover)] hover:text-[var(--text-primary)] cursor-pointer disabled:opacity-45 disabled:pointer-events-none"
          >
            <FileCode weight="duotone" className="h-4 w-4" />
          </button>
        </Tooltip>

        <Tooltip content="Удалить профиль">
          <button
            type="button"
            disabled={deleting || switching}
            onClick={() => onDelete(profile)}
            aria-label="Удалить профиль"
            className="inline-flex h-7 w-7 items-center justify-center rounded-lg text-[var(--text-secondary)] transition-colors hover:bg-[#EF4444]/10 hover:text-[#EF4444] cursor-pointer disabled:opacity-45 disabled:pointer-events-none"
          >
            <Trash weight="duotone" className="h-4 w-4" />
          </button>
        </Tooltip>
      </div>
    </div>
  );
}
