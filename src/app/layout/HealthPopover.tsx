/**
 * Compact runtime health summary popover showing core service states, active warnings, and copy action.
 */

import { Check, Copy } from "@phosphor-icons/react";
import { useEffect, useRef, useState } from "react";
import type { HealthSeverity, RuntimeStatus, Warning } from "@/shared/api/types";
import { formatError, formatWarning } from "@/shared/i18n";
import { copyToClipboard, isVpnActiveState } from "@/shared/lib/format";
import { Button } from "@/shared/ui/Button";
import { StatusDot, type StatusDotTone } from "@/shared/ui/StatusDot";

const COPY_FEEDBACK_RESET_MS = 1_200;

function getWarningDotTone(severity: HealthSeverity): StatusDotTone {
  switch (severity) {
    case "error":
      return "danger";
    case "warn":
      return "warn";
    case "ok":
      return "ok";
  }
}

function StatusMetricRow({ label, tone, value }: { label: string; tone: StatusDotTone; value: string }) {
  return (
    <div className="flex items-center justify-between">
      <span className="text-[var(--text-secondary)]">{label}</span>
      <span className="flex items-center gap-1.5 font-mono text-[var(--text-primary)]">
        <StatusDot tone={tone} size="xs" />
        {value}
      </span>
    </div>
  );
}

function ProxyPortRow({ standardPort }: { standardPort: number }) {
  const [copiedPort, setCopiedPort] = useState(false);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const handleCopyStandardPort = async () => {
    const ok = await copyToClipboard(`127.0.0.1:${standardPort}`);
    if (!ok) return;
    setCopiedPort(true);
    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current);
    }
    copyTimerRef.current = window.setTimeout(() => {
      setCopiedPort(false);
      copyTimerRef.current = null;
    }, COPY_FEEDBACK_RESET_MS);
  };

  return (
    <div className="flex items-center justify-between border-t border-[var(--border)] pt-1.5">
      <span className="text-[var(--text-secondary)]">Прокси</span>
      <button
        type="button"
        onClick={() => void handleCopyStandardPort()}
        title={`Скопировать 127.0.0.1:${standardPort}`}
        className="inline-flex items-center gap-1.5 rounded px-1.5 py-0.5 font-mono text-[11px] tabular-nums text-[var(--text-primary)] transition-colors hover:bg-[var(--surface-hover)] cursor-pointer"
      >
        <span>:{standardPort}</span>
        <span className="inline-flex h-3 w-3 items-center justify-center">
          {copiedPort ? (
            <Check weight="bold" className="h-3 w-3 text-[var(--status-ok)]" />
          ) : (
            <Copy className="h-3 w-3 text-[var(--text-muted)]" />
          )}
        </span>
      </button>
    </div>
  );
}

function PopoverWarningsList({ warnings }: { warnings: Warning[] }) {
  if (warnings.length === 0) return null;
  return (
    <div className="space-y-1.5 border-t border-[var(--border)] pt-2">
      {warnings.map((w) => {
        const formatted = formatWarning(w);
        return (
          <div key={`${w.code}-${formatted.title}-${formatted.detail}`} className="flex items-start gap-2">
            <StatusDot tone={getWarningDotTone(formatted.severity)} size="xs" className="mt-1.5" />
            <div className="min-w-0 break-words">
              <div className="text-[11.5px] font-medium text-[var(--text-primary)]">{formatted.title}</div>
              <div className="text-[11px] text-[var(--text-secondary)]">{formatted.detail}</div>
            </div>
          </div>
        );
      })}
    </div>
  );
}

interface HealthPopoverProps {
  status: RuntimeStatus;
  warnings: Warning[];
  hasProfiles: boolean;
  vpnDisabled: boolean;
  onToggleVpn: () => void;
  onClose: () => void;
}

export function HealthPopover({
  status,
  warnings,
  hasProfiles,
  vpnDisabled,
  onToggleVpn,
  onClose,
}: HealthPopoverProps) {
  const isActive = isVpnActiveState(status.state);
  const mihomoLabel = status.mihomoVersion ?? (status.mihomoRunning ? "ON" : "OFF");

  return (
    <div className="animate-lark-pop absolute bottom-full left-0 z-40 mb-2 max-h-[380px] w-[264px] space-y-2.5 overflow-y-auto rounded-xl border border-[var(--border-strong)] bg-[var(--surface)] p-3 shadow-2xl">
      <div className="space-y-1.5 text-[11.5px]">
        <StatusMetricRow label="mihomo" tone={status.mihomoRunning ? "ok" : "idle"} value={mihomoLabel} />
        <StatusMetricRow
          label="Перехватчик"
          tone={status.interceptorActive ? "ok" : "idle"}
          value={status.interceptorActive ? "ON" : "OFF"}
        />
        <StatusMetricRow
          label="Служба"
          tone={status.serviceConnected ? "ok" : "warn"}
          value={status.serviceConnected ? "OK" : "OFF"}
        />
        <StatusMetricRow
          label="Kill-Switch"
          tone={status.killSwitchActive ? "warn" : "idle"}
          value={status.killSwitchActive ? "ON" : "OFF"}
        />
        <ProxyPortRow standardPort={status.standardPort} />
      </div>

      {status.lastError && (
        <div className="rounded-lg border border-[var(--status-danger)]/30 bg-[var(--status-danger)]/10 px-2.5 py-1.5 text-[11px] break-words text-[var(--status-danger)]">
          {formatError(status.lastError)}
        </div>
      )}

      <PopoverWarningsList warnings={warnings} />

      {hasProfiles && (
        <div className="border-t border-[var(--border)] pt-2">
          <Button
            variant={isActive ? "secondary" : "primary"}
            size="sm"
            disabled={vpnDisabled}
            className="w-full"
            onClick={() => {
              onClose();
              onToggleVpn();
            }}
          >
            {isActive ? "Отключить туннель" : "Подключить туннель"}
          </Button>
        </div>
      )}
    </div>
  );
}
