import { Check, CircleNotch, FileCode, Gauge, Trash } from "@phosphor-icons/react";
import type { Profile } from "@/shared/api/types";
import { cn, formatHostPort, formatLatency, formatProfileProtocol, getLatencyTextClass } from "@/shared/lib/format";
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

function getCardBorderClass(active: boolean, connected: boolean): string {
  if (active && connected) {
    return "border-[var(--accent)]/45 bg-[var(--surface)]";
  }
  if (active) {
    return "border-[var(--border-strong)] bg-[var(--surface)]";
  }
  return "border-[var(--border)] bg-[var(--surface)]/70 hover:border-[var(--border-strong)] hover:bg-[var(--surface-hover)]";
}

function getCheckCircleClass(active: boolean, connected: boolean): string {
  if (active && connected) {
    return "border-[var(--accent)] bg-[var(--accent)] text-[var(--accent-fg)]";
  }
  if (active) {
    return "border-[var(--accent)]/60 bg-[var(--accent-soft)] text-[var(--accent)]";
  }
  return "border-[var(--border-strong)] bg-transparent text-transparent group-hover:border-[var(--text-muted)]";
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
  return (
    // biome-ignore lint/a11y/useSemanticElements: card wraps nested action buttons
    <div
      role="button"
      tabIndex={0}
      aria-disabled={selectDisabled || deleting}
      onClick={(e) => {
        if (e.target instanceof Element && e.target.closest("[data-profile-actions]")) return;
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
        getCardBorderClass(active, connected),
      )}
    >
      <div className="flex min-w-0 items-center gap-3">
        <div
          className={cn(
            "flex h-5 w-5 shrink-0 items-center justify-center rounded-full border transition-colors",
            getCheckCircleClass(active, connected),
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
            <span className="truncate text-[13.5px] font-medium text-[var(--text-primary)]">{profile.name}</span>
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
            <span className="truncate">{formatHostPort(profile.server, profile.port)}</span>
            {profile.sourceFormat && (
              <span className="shrink-0 whitespace-nowrap text-[10.5px] uppercase text-[var(--text-muted)]">
                · {profile.sourceFormat}
              </span>
            )}
          </div>
        </div>
      </div>

      <div data-profile-actions className="flex shrink-0 items-center gap-1.5">
        <Tooltip content="Проверить задержку">
          <button
            type="button"
            disabled={testing || deleting}
            onClick={() => onTestDelay(profile.id)}
            className={cn(
              "inline-flex h-7 min-w-[60px] items-center justify-center gap-1 rounded-lg border px-2 font-mono text-[11.5px] tabular-nums transition-colors cursor-pointer disabled:opacity-45 disabled:pointer-events-none",
              "border-[var(--border)] bg-[var(--surface-subtle)] hover:bg-[var(--surface-hover)]",
              getLatencyTextClass(profile.latencyMs),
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
            className="inline-flex h-7 w-7 items-center justify-center rounded-lg text-[var(--text-secondary)] transition-colors hover:bg-[var(--status-danger)]/10 hover:text-[var(--status-danger)] cursor-pointer disabled:opacity-45 disabled:pointer-events-none"
          >
            <Trash weight="duotone" className="h-4 w-4" />
          </button>
        </Tooltip>
      </div>
    </div>
  );
}
