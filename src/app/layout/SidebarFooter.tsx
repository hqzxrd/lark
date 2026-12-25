import { Warning } from "@phosphor-icons/react";
import { useEffect, useRef } from "react";
import { useConfig, useVpn } from "@/app/runtime";
import type { ConnectionState, Profile } from "@/shared/api/types";
import { getWarningSeverity } from "@/shared/i18n";
import { cn, formatLatency } from "@/shared/lib/format";
import { StatusDot, type StatusDotTone } from "@/shared/ui/StatusDot";
import { HealthPopover } from "./HealthPopover";

interface FooterSummaryInput {
  state: ConnectionState;
  applyingChanges: boolean;
  hasErrorWarning: boolean;
  hasWarn: boolean;
  warningsCount: number;
  activeProfile: Profile | null;
}

function getFooterTone(input: FooterSummaryInput): StatusDotTone {
  if (input.hasErrorWarning) return "danger";
  if (input.applyingChanges || input.state === "connecting") return "connecting";
  if (input.hasWarn) return "warn";
  if (input.state === "connected") return "accent";
  return "idle";
}

function getFooterLabel(input: FooterSummaryInput): string {
  if (input.hasErrorWarning) return "Ошибка";
  if (input.applyingChanges) return "Применение…";
  if (input.state === "connecting") return "Подключение…";
  if (input.state === "degraded") return "Ограничено";
  if (input.warningsCount > 0) return `Статус (${input.warningsCount})`;
  if (input.state === "connected" && input.activeProfile) {
    return input.activeProfile.name;
  }
  if (input.state === "connected") return "Активен";
  return "Готов";
}

function getFooterTriggerClass(hasErrorWarning: boolean, hasWarn: boolean): string {
  if (hasErrorWarning) {
    return "bg-[var(--status-danger)]/10 text-[var(--status-danger)] hover:bg-[var(--status-danger)]/15";
  }
  if (hasWarn) {
    return "bg-[var(--status-warn)]/10 text-[var(--status-warn)] hover:bg-[var(--status-warn)]/15";
  }
  return "text-[var(--text-secondary)] hover:bg-[var(--surface-hover)] hover:text-[var(--text-primary)]";
}

export function SidebarFooter({
  healthOpen,
  setHealthOpen,
  activeProfile,
}: {
  healthOpen: boolean;
  setHealthOpen: (updater: boolean | ((prev: boolean) => boolean)) => void;
  activeProfile: Profile | null;
}) {
  const { status, applyingChanges, togglingVpn, switchingProfileId, toggleVpn } = useVpn();
  const { profiles } = useConfig();
  const footerRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!healthOpen) return;
    const onPointerDown = (e: MouseEvent) => {
      if (footerRef.current && e.target instanceof Node && !footerRef.current.contains(e.target)) {
        setHealthOpen(false);
      }
    };
    window.addEventListener("mousedown", onPointerDown);
    return () => {
      window.removeEventListener("mousedown", onPointerDown);
    };
  }, [healthOpen, setHealthOpen]);

  const warnings = Array.isArray(status.warnings) ? status.warnings : [];
  const hasErrorWarning = status.state === "error" || warnings.some((w) => getWarningSeverity(w) === "error");
  const hasWarn = status.state === "degraded" || warnings.some((w) => getWarningSeverity(w) === "warn");

  const summaryInput: FooterSummaryInput = {
    state: status.state,
    applyingChanges,
    hasErrorWarning,
    hasWarn,
    warningsCount: warnings.length,
    activeProfile,
  };
  const footerTone = getFooterTone(summaryInput);
  const footerLabel = getFooterLabel(summaryInput);
  const footerVpnDisabled = togglingVpn || switchingProfileId !== null || status.state === "connecting";

  const showWarningIcon = hasErrorWarning || warnings.length > 0;
  const showLatency = !showWarningIcon && status.state === "connected" && activeProfile !== null;

  return (
    <div ref={footerRef} className="relative mx-3 border-t border-[var(--border)] pt-2.5">
      <button
        type="button"
        onClick={() => setHealthOpen((prev) => !prev)}
        className={cn(
          "flex w-full items-center justify-between gap-2 rounded-lg px-2 py-1.5 text-[11.5px] font-medium transition-colors cursor-pointer",
          getFooterTriggerClass(hasErrorWarning, hasWarn),
        )}
      >
        <span className="flex min-w-0 items-center gap-2">
          <StatusDot tone={footerTone} pulse={applyingChanges} size="xs" />
          <span className="truncate">{footerLabel}</span>
        </span>

        {showWarningIcon && <Warning weight="bold" className="h-3.5 w-3.5 shrink-0" />}
        {showLatency && activeProfile && (
          <span className="shrink-0 font-mono text-[10.5px] tabular-nums text-[var(--text-muted)]">
            {formatLatency(activeProfile.latencyMs)}
          </span>
        )}
      </button>

      {healthOpen && (
        <HealthPopover
          status={status}
          warnings={warnings}
          hasProfiles={profiles.length > 0}
          vpnDisabled={footerVpnDisabled}
          onToggleVpn={() => void toggleVpn()}
          onClose={() => setHealthOpen(false)}
        />
      )}
    </div>
  );
}
