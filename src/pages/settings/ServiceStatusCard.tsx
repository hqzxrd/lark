/**
 * Settings card displaying live status pills for `lark-service`, ProxiFyre, and `ndisrd` with install actions.
 */

import { optionalModules } from "@modules/optional";
import { ArrowsClockwise } from "@phosphor-icons/react";
import type { ManagedComponentId, ServiceActionKind } from "@/app/runtime";
import type { AppSettings, ServiceStatus } from "@/shared/api/types";
import { cn } from "@/shared/lib/format";
import { Button } from "@/shared/ui/Button";
import { StatusDot, type StatusDotTone } from "@/shared/ui/StatusDot";
import { Tooltip } from "@/shared/ui/Tooltip";

function getLarkServiceDotTone(serviceStatus: ServiceStatus | null): StatusDotTone {
  if (serviceStatus?.pipeConnected) return "ok";
  if (serviceStatus?.installed) return "warn";
  return "idle";
}

function getProxifyreDotTone(serviceStatus: ServiceStatus | null): StatusDotTone {
  if (serviceStatus?.proxifyreRunning) return "ok";
  if (serviceStatus?.proxifyreInstalled) return "warn";
  return "idle";
}

function formatLarkServiceTooltip(serviceStatus: ServiceStatus | null, protectedDns: boolean): string {
  if (!serviceStatus) {
    return "Привилегированная служба для Per-App перехвата, Защищённого DNS и Kill-Switch без постоянного UAC";
  }
  const showNrpt = optionalModules.length > 0 || protectedDns || serviceStatus.activeNrptCount > 0;
  const nrptPart = showNrpt ? ` · NRPT: ${serviceStatus.activeNrptCount}` : "";
  const installed = serviceStatus.installed ? "да" : "нет";
  const running = serviceStatus.running ? "да" : "нет";
  const pipe = serviceStatus.pipeConnected ? "подключён" : "нет";
  const wfp = serviceStatus.wfpDynamicActive ? "активен" : "выкл";
  return `Установлена: ${installed} · Запущена: ${running} · Канал: ${pipe} · WFP: ${wfp}${nrptPart}`;
}

function formatProxifyreTooltip(serviceStatus: ServiceStatus | null): string {
  if (!serviceStatus) {
    return "Служба перехвата сокетов ProxiFyre";
  }
  const installed = serviceStatus.proxifyreInstalled ? "да" : "нет";
  const running = serviceStatus.proxifyreRunning ? "да" : "нет";
  const startType = serviceStatus.proxifyreStartType ?? "—";
  return `Установлен: ${installed} · Запущен: ${running} · Старт: ${startType}`;
}

function ServiceStatusPills({
  serviceStatus,
  protectedDns,
}: {
  serviceStatus: ServiceStatus | null;
  protectedDns: boolean;
}) {
  return (
    <div className="flex flex-wrap items-center gap-2">
      <Tooltip content={formatLarkServiceTooltip(serviceStatus, protectedDns)}>
        <span className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border)] bg-[var(--surface-subtle)] px-2 py-1 text-[11.5px] font-medium text-[var(--text-primary)]">
          <StatusDot tone={getLarkServiceDotTone(serviceStatus)} size="xs" />
          lark-service
        </span>
      </Tooltip>

      <Tooltip content={formatProxifyreTooltip(serviceStatus)}>
        <span className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border)] bg-[var(--surface-subtle)] px-2 py-1 text-[11.5px] font-medium text-[var(--text-primary)]">
          <StatusDot tone={getProxifyreDotTone(serviceStatus)} size="xs" />
          ProxiFyre
        </span>
      </Tooltip>

      <Tooltip
        content={
          serviceStatus?.ndisrdRunning
            ? "Драйвер Windows Packet Filter (ndisrd) активен"
            : "Драйвер Windows Packet Filter (ndisrd) не запущен"
        }
      >
        <span className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border)] bg-[var(--surface-subtle)] px-2 py-1 text-[11.5px] font-medium text-[var(--text-primary)]">
          <StatusDot tone={serviceStatus?.ndisrdRunning ? "ok" : "idle"} size="xs" />
          ndisrd
        </span>
      </Tooltip>
    </div>
  );
}

function ServiceActionButtons({
  serviceStatus,
  serviceAction,
  actionsDisabled,
  onServiceAction,
}: {
  serviceStatus: ServiceStatus | null;
  serviceAction: ServiceActionKind;
  actionsDisabled: boolean;
  onServiceAction: (action: "install" | "uninstall") => void;
}) {
  if (serviceStatus === null) {
    return (
      <Button variant="secondary" size="xs" disabled loading>
        Проверка…
      </Button>
    );
  }
  if (serviceStatus.installed) {
    return (
      <>
        <Button
          variant={serviceStatus.pipeConnected ? "secondary" : "primary"}
          size="xs"
          loading={serviceAction === "install"}
          disabled={actionsDisabled}
          onClick={() => onServiceAction("install")}
        >
          Переустановить
        </Button>
        <Button
          variant="danger"
          size="xs"
          loading={serviceAction === "uninstall"}
          disabled={actionsDisabled}
          onClick={() => onServiceAction("uninstall")}
        >
          Удалить службу
        </Button>
      </>
    );
  }
  return (
    <Button
      variant="primary"
      size="xs"
      loading={serviceAction === "install"}
      disabled={actionsDisabled}
      onClick={() => onServiceAction("install")}
    >
      Установить службу
    </Button>
  );
}

interface ServiceStatusCardProps {
  serviceStatus: ServiceStatus | null;
  settings: AppSettings;
  serviceAction: ServiceActionKind;
  serviceBusy: boolean;
  serviceRefreshing: boolean;
  updatingComponent: ManagedComponentId | null;
  onRefresh: () => void;
  onServiceAction: (action: "install" | "uninstall") => void;
}

export function ServiceStatusCard({
  serviceStatus,
  settings,
  serviceAction,
  serviceBusy,
  serviceRefreshing,
  updatingComponent,
  onRefresh,
  onServiceAction,
}: ServiceStatusCardProps) {
  const actionsDisabled = serviceBusy || updatingComponent !== null;

  return (
    <section className="rounded-xl border border-[var(--border)] bg-[var(--surface)] px-3.5 py-2.5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <ServiceStatusPills serviceStatus={serviceStatus} protectedDns={settings.protectedDns} />

        <div className="flex items-center gap-1.5">
          <Tooltip content="Обновить статус служб">
            <Button
              variant="ghost"
              size="icon"
              disabled={serviceRefreshing || actionsDisabled}
              onClick={onRefresh}
              aria-label="Обновить статус служб"
            >
              <ArrowsClockwise weight="bold" className={cn("h-3.5 w-3.5", serviceRefreshing && "animate-spin")} />
            </Button>
          </Tooltip>

          <ServiceActionButtons
            serviceStatus={serviceStatus}
            serviceAction={serviceAction}
            actionsDisabled={actionsDisabled}
            onServiceAction={onServiceAction}
          />
        </div>
      </div>
    </section>
  );
}
