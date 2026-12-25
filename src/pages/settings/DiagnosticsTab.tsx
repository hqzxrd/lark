/**
 * Diagnostics settings tab displaying UDP/MTU/NAT probe results and recent mihomo logs.
 */

import { ArrowsClockwise, Broadcast, Copy, Scroll } from "@phosphor-icons/react";
import type { UdpDiagnosticsReport } from "@/shared/api/types";
import { cn } from "@/shared/lib/format";
import { Badge } from "@/shared/ui/Badge";
import { Button } from "@/shared/ui/Button";
import { SettingsSection } from "@/shared/ui/SettingsSection";
import { Tooltip } from "@/shared/ui/Tooltip";
import type { SettingsDiagnosticsState } from "./useSettingsDiagnostics";

function UdpDiagnosticsSection({
  report,
  running,
  onRun,
}: {
  report: UdpDiagnosticsReport | null;
  running: boolean;
  onRun: () => void;
}) {
  return (
    <div className="space-y-2.5 px-3.5 py-2.5">
      <div className="flex items-center justify-between gap-3">
        <Tooltip content="Проверка SOCKS5 UDP Associate, прохождения пакетов MTU 1200/1350/1400 и типа NAT">
          <div className="flex items-center gap-2">
            <Broadcast weight="duotone" className="h-4 w-4 text-[var(--text-secondary)]" />
            <span className="text-[12.5px] font-medium text-[var(--text-primary)]">Диагностика UDP / MTU / NAT</span>
          </div>
        </Tooltip>

        <Button variant="secondary" size="xs" loading={running} onClick={onRun}>
          Проверить
        </Button>
      </div>

      {report && (
        <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
          <Badge tone={report.socksReachable ? "ok" : "danger"} mono>
            SOCKS5 {report.socksReachable ? "OK" : "FAIL"}
          </Badge>
          <Badge tone={report.mtu1200Ok ? "ok" : "danger"} mono>
            MTU 1200 {report.mtu1200Ok ? "OK" : "FAIL"}
          </Badge>
          <Badge tone={report.mtu1350Ok ? "ok" : "warn"} mono>
            MTU 1350 {report.mtu1350Ok ? "OK" : "FAIL"}
          </Badge>
          <Badge tone={report.mtu1400Ok ? "ok" : "warn"} mono>
            MTU 1400 {report.mtu1400Ok ? "OK" : "FAIL"}
          </Badge>
          <Tooltip
            content={
              <div className="space-y-1">
                <div>NAT: {report.natType}</div>
                {report.mappedAddress && <div className="font-mono text-[11px]">Mapped: {report.mappedAddress}</div>}
                {(report.notes ?? []).map((n) => (
                  <div key={n} className="opacity-80">
                    {n}
                  </div>
                ))}
              </div>
            }
          >
            <Badge tone="accent" mono>
              NAT: {report.natType}
            </Badge>
          </Tooltip>
        </div>
      )}
    </div>
  );
}

function MihomoLogSection({
  logs,
  loading,
  onCopy,
  onRefresh,
}: {
  logs: string[];
  loading: boolean;
  onCopy: () => void;
  onRefresh: () => void;
}) {
  return (
    <div>
      <div className="flex items-center justify-between px-3.5 py-2.5">
        <div className="flex items-center gap-2 text-[12.5px] font-medium text-[var(--text-primary)]">
          <Scroll weight="duotone" className="h-4 w-4 text-[var(--text-secondary)]" />
          <span>Журнал mihomo</span>
        </div>

        <div className="flex items-center gap-1">
          <Tooltip content="Скопировать журнал">
            <Button
              variant="ghost"
              size="icon"
              disabled={logs.length === 0}
              onClick={onCopy}
              aria-label="Скопировать журнал"
            >
              <Copy weight="duotone" className="h-3.5 w-3.5" />
            </Button>
          </Tooltip>
          <Tooltip content="Обновить журнал">
            <Button variant="ghost" size="icon" disabled={loading} onClick={onRefresh} aria-label="Обновить журнал">
              <ArrowsClockwise weight="bold" className={cn("h-3.5 w-3.5", loading && "animate-spin")} />
            </Button>
          </Tooltip>
        </div>
      </div>

      <div className="border-t border-[var(--border)] bg-[var(--surface-subtle)] px-3.5 py-2.5">
        <pre className="max-h-[260px] overflow-auto font-mono text-[11px] leading-relaxed text-[var(--text-secondary)] select-text whitespace-pre-wrap break-all">
          {logs.length > 0 ? logs.join("\n") : "Журнал пуст"}
        </pre>
      </div>
    </div>
  );
}

export function DiagnosticsTab({ diagnostics }: { diagnostics: SettingsDiagnosticsState }) {
  return (
    <SettingsSection>
      <UdpDiagnosticsSection
        report={diagnostics.diagnosticsReport}
        running={diagnostics.diagnosticsRunning}
        onRun={() => void diagnostics.handleRunDiagnostics()}
      />
      <MihomoLogSection
        logs={diagnostics.logs}
        loading={diagnostics.logsLoading}
        onCopy={() => void diagnostics.handleCopyLogs()}
        onRefresh={() => void diagnostics.loadLogs()}
      />
    </SettingsSection>
  );
}
