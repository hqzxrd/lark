import { useCallback, useMemo, useState } from "react";
import { useUi, useVpn } from "@/app/runtime";
import { WARNING_CODES } from "@/shared/api/constants";
import { larkApi } from "@/shared/api/tauri";
import { type FormattedWarning, formatError, UI_MESSAGES } from "@/shared/i18n";
import { cn } from "@/shared/lib/format";
import { useAsyncAction } from "@/shared/lib/useAsyncAction";
import { Button } from "@/shared/ui/Button";
import { StatusDot } from "@/shared/ui/StatusDot";
import { Tooltip } from "@/shared/ui/Tooltip";
import { buildDisplayWarnings } from "./dashboard-builders";

const MAX_COLLAPSED_WARNINGS = 2;

export function selectCollapsedWarnings(warnings: FormattedWarning[]): FormattedWarning[] {
  if (warnings.length <= MAX_COLLAPSED_WARNINGS) return warnings;
  const visible = warnings.slice(0, MAX_COLLAPSED_WARNINGS);
  const sysProxy = warnings.find((w) => w.code === WARNING_CODES.WINDOWS_SYSTEM_PROXY_ACTIVE);
  if (sysProxy && !visible.includes(sysProxy)) {
    visible.push(sysProxy);
  }
  return visible;
}

interface WarningItemProps {
  warning: FormattedWarning;
  disablingSysProxy: boolean;
  disablingUdpOffload: boolean;
  onDisableSystemProxy: () => void;
  onDisableUdpOffload: () => void;
}

function WarningItem({
  warning,
  disablingSysProxy,
  disablingUdpOffload,
  onDisableSystemProxy,
  onDisableUdpOffload,
}: WarningItemProps) {
  const isErr = warning.severity === "error";
  const detailText = warning.detail;

  return (
    <div
      className={cn(
        "animate-lark-pop flex flex-wrap items-center justify-between gap-2 rounded-xl border px-3.5 py-2 text-[12px]",
        isErr
          ? "border-[var(--status-danger)]/35 bg-[var(--status-danger)]/8 text-[var(--status-danger)]"
          : "border-[var(--status-warn)]/35 bg-[var(--status-warn)]/8 text-[var(--text-primary)]",
      )}
    >
      <Tooltip content={detailText} className="min-w-0 flex-1">
        <div className="flex min-w-0 items-start gap-2">
          <StatusDot tone={isErr ? "danger" : "warn"} size="xs" className="mt-1.5" />
          <span className="min-w-0 break-words leading-snug">
            <span className="font-medium">{warning.title}:</span>{" "}
            <span className={isErr ? "opacity-90" : "text-[var(--text-secondary)]"}>{detailText}</span>
          </span>
        </div>
      </Tooltip>

      {warning.code === WARNING_CODES.WINDOWS_SYSTEM_PROXY_ACTIVE && (
        <Button variant="secondary" size="xs" loading={disablingSysProxy} onClick={onDisableSystemProxy}>
          {disablingSysProxy ? "Отключение…" : "Отключить системный прокси"}
        </Button>
      )}

      {warning.code === WARNING_CODES.WINDOWS_UDP_OFFLOAD_ENABLED && (
        <Button variant="secondary" size="xs" loading={disablingUdpOffload} onClick={onDisableUdpOffload}>
          {disablingUdpOffload ? "Отключение…" : "Отключить UDP Offload (URO/USO)"}
        </Button>
      )}
    </div>
  );
}

export function WarningsBar() {
  const { notify } = useUi();
  const { status, refreshStatus } = useVpn();
  const { busy: disablingSysProxy, run: runDisableSysProxy } = useAsyncAction();
  const { busy: disablingUdpOffload, run: runDisableUdpOffload } = useAsyncAction();
  const [showAllWarnings, setShowAllWarnings] = useState(false);

  const warnings = useMemo(() => buildDisplayWarnings(status), [status]);

  const handleDisableSystemProxy = useCallback(
    () =>
      runDisableSysProxy(async () => {
        try {
          await larkApi.disableSystemProxy();
          await refreshStatus();
          notify(UI_MESSAGES.systemProxyDisabled, "ok");
        } catch (err) {
          notify(formatError(err), "error");
        }
      }),
    [notify, refreshStatus, runDisableSysProxy],
  );

  const handleDisableUdpOffload = useCallback(
    () =>
      runDisableUdpOffload(async () => {
        try {
          await larkApi.disableUdpOffload();
          await refreshStatus();
          notify(UI_MESSAGES.udpOffloadDisabled, "ok");
        } catch (err) {
          notify(formatError(err), "error");
        }
      }),
    [notify, refreshStatus, runDisableUdpOffload],
  );

  if (warnings.length === 0) return null;

  const collapsedWarnings = selectCollapsedWarnings(warnings);
  const visibleWarnings = showAllWarnings ? warnings : collapsedWarnings;
  const hiddenCount = warnings.length - collapsedWarnings.length;

  return (
    <div className="space-y-1.5">
      {visibleWarnings.map((w) => (
        <WarningItem
          key={`${w.code}-${w.title}-${w.detail}`}
          warning={w}
          disablingSysProxy={disablingSysProxy}
          disablingUdpOffload={disablingUdpOffload}
          onDisableSystemProxy={() => void handleDisableSystemProxy()}
          onDisableUdpOffload={() => void handleDisableUdpOffload()}
        />
      ))}

      {hiddenCount > 0 && (
        <div className="flex justify-end">
          <button
            type="button"
            onClick={() => setShowAllWarnings((v) => !v)}
            className="text-[11px] font-medium text-[var(--text-secondary)] transition-colors hover:text-[var(--text-primary)] cursor-pointer"
          >
            {showAllWarnings ? "Свернуть предупреждения" : `Ещё предупреждений: +${hiddenCount}`}
          </button>
        </div>
      )}
    </div>
  );
}
