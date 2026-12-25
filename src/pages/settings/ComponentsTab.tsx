/**
 * Settings tab for managing mihomo, ProxiFyre, GeoDB updates, and the privileged service card.
 */

import { ArrowsClockwise, Check, DownloadSimple, Package } from "@phosphor-icons/react";
import type { ManagedComponentId } from "@/app/runtime";
import type { ComponentProgressEvent, ComponentVersionInfo } from "@/shared/api/types";
import { formatError, formatGeodbInstalledLabel } from "@/shared/i18n";
import { cn } from "@/shared/lib/format";
import { Badge } from "@/shared/ui/Badge";
import { Button } from "@/shared/ui/Button";
import { SettingsRow } from "@/shared/ui/SettingsRow";
import { SettingsSection } from "@/shared/ui/SettingsSection";
import { type BinaryComponentMeta, BinaryComponentRow, ComponentProgressBar } from "./BinaryComponentRow";
import { ServiceStatusCard } from "./ServiceStatusCard";
import type { ComponentsManagerState } from "./useComponentsManager";

const MIHOMO_META: BinaryComponentMeta = {
  id: "mihomo",
  title: "Ядро mihomo",
  missingBadgeLabel: "Не найден",
  defaultPathLabel: "Портативная папка bin/mihomo.exe",
  resetTooltip: "Сбросить на встроенный bin/mihomo.exe",
  resetAriaLabel: "Сбросить путь mihomo",
  pickTooltip: "Указать локальный файл mihomo.exe вручную",
  pickButtonLabel: "Выбрать",
  installButtonLabel: "Скачать",
};

const PROXIFYRE_META: BinaryComponentMeta = {
  id: "proxifyre",
  title: "ProxiFyre",
  missingBadgeLabel: "Не установлен",
  defaultPathLabel: "C:\\Program Files\\ProxiFyre (авто)",
  resetTooltip: "Сбросить на автопоиск",
  resetAriaLabel: "Сбросить путь ProxiFyre",
  pickTooltip: "Указать папку ProxiFyre вручную",
  pickButtonLabel: "Папка",
  installButtonLabel: "Установить",
};

function GeodbStatusBadges({ info }: { info: ComponentVersionInfo | null }) {
  if (!info) return null;

  const installedLabel = formatGeodbInstalledLabel(info.geodbState) ?? info.installedVersion;
  const installedBadge = installedLabel ? (
    <Badge tone="neutral" mono>
      {installedLabel}
    </Badge>
  ) : (
    <Badge tone="warn">Не найдены</Badge>
  );

  let updateBadge = null;
  if (!info.error) {
    if (info.updateAvailable) {
      updateBadge = (
        <Badge tone="ok" mono={Boolean(info.latestVersion)}>
          {info.latestVersion ? `→ ${info.latestVersion}` : "Доступно обновление"}
        </Badge>
      );
    } else if (info.latestVersion || installedLabel) {
      updateBadge = (
        <Badge tone="ok">
          <Check className="h-2.5 w-2.5" />
          Актуально
        </Badge>
      );
    }
  }

  return (
    <>
      {installedBadge}
      {updateBadge}
    </>
  );
}

function GeodbComponentRow({
  info,
  updatingComponent,
  progress,
  updateLocked,
  onUpdate,
}: {
  info: ComponentVersionInfo | null;
  updatingComponent: ManagedComponentId | null;
  progress: ComponentProgressEvent | null;
  updateLocked: boolean;
  onUpdate: () => void;
}) {
  const installedLabel = info ? (formatGeodbInstalledLabel(info.geodbState) ?? info.installedVersion) : null;
  const needsAction = Boolean(info && !installedLabel) || Boolean(info?.updateAvailable);

  return (
    <div className="px-3.5 py-3">
      <div className="flex items-center justify-between gap-3">
        <div className="min-w-0 flex-1 space-y-0.5">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-[12.5px] font-medium text-[var(--text-primary)]">Geo-базы (RU / Private)</span>
            <GeodbStatusBadges info={info} />
          </div>
          <div className="text-[11px] text-[var(--text-muted)]">
            geoip.metadb + geosite.dat для обхода RU-доменов и локальных сетей
          </div>
          {info?.error && <div className="text-[11px] text-[var(--status-warn)]">{formatError(info.error)}</div>}
        </div>

        <div className="flex shrink-0 items-center gap-1.5">
          <Button
            variant={needsAction ? "primary" : "secondary"}
            size="xs"
            loading={updatingComponent === "geodb"}
            disabled={updateLocked}
            onClick={onUpdate}
          >
            <DownloadSimple weight="bold" className="h-3 w-3" />
            {info && !installedLabel ? "Скачать" : "Обновить"}
          </Button>
        </div>
      </div>
      <ComponentProgressBar componentId="geodb" updatingComponent={updatingComponent} progress={progress} />
    </div>
  );
}

export function ComponentsTab({ componentsManager }: { componentsManager: ComponentsManagerState }) {
  const mihomoInfo = componentsManager.updatesReport?.mihomo ?? null;
  const proxifyreInfo = componentsManager.updatesReport?.proxifyre ?? null;
  const geodbInfo = componentsManager.updatesReport?.geodb ?? null;
  const updateLocked = componentsManager.updatingComponent !== null || componentsManager.serviceBusy;
  const pathLocked = componentsManager.pickingPath !== null || componentsManager.updatingComponent !== null;

  return (
    <>
      <SettingsSection>
        <SettingsRow
          label={
            <div className="flex items-center gap-2">
              <Package weight="duotone" className="h-4 w-4 text-[var(--text-secondary)]" />
              <span className="text-[12.5px] font-medium text-[var(--text-primary)]">
                Загрузка и обновление компонентов
              </span>
            </div>
          }
        >
          <Button
            variant="secondary"
            size="xs"
            loading={componentsManager.checkingUpdates}
            disabled={componentsManager.updatingComponent !== null}
            onClick={() => void componentsManager.handleCheckUpdates()}
          >
            <ArrowsClockwise
              weight="bold"
              className={cn("h-3 w-3", componentsManager.checkingUpdates && "animate-spin")}
            />
            Проверить обновления
          </Button>
        </SettingsRow>

        <BinaryComponentRow
          meta={MIHOMO_META}
          versionLabel={componentsManager.mihomoVersionLabel}
          info={mihomoInfo}
          customPath={componentsManager.settings.mihomoPath}
          pickingThis={componentsManager.pickingPath === "mihomo"}
          pathLocked={pathLocked}
          updatingComponent={componentsManager.updatingComponent}
          progress={componentsManager.componentProgress}
          updateLocked={updateLocked}
          onResetPath={() => void componentsManager.handleResetMihomo()}
          onPickPath={() => void componentsManager.handlePickMihomo()}
          onUpdate={() => void componentsManager.handleUpdateComponent("mihomo")}
        />

        <BinaryComponentRow
          meta={PROXIFYRE_META}
          versionLabel={componentsManager.proxifyreVersionLabel}
          info={proxifyreInfo}
          customPath={componentsManager.settings.proxifyreDir}
          pickingThis={componentsManager.pickingPath === "proxifyre"}
          pathLocked={pathLocked}
          updatingComponent={componentsManager.updatingComponent}
          progress={componentsManager.componentProgress}
          updateLocked={updateLocked}
          onResetPath={() => void componentsManager.handleResetProxifyre()}
          onPickPath={() => void componentsManager.handlePickProxifyre()}
          onUpdate={() => void componentsManager.handleUpdateComponent("proxifyre")}
        />

        <GeodbComponentRow
          info={geodbInfo}
          updatingComponent={componentsManager.updatingComponent}
          progress={componentsManager.componentProgress}
          updateLocked={updateLocked}
          onUpdate={() => void componentsManager.handleUpdateComponent("geodb")}
        />
      </SettingsSection>

      <ServiceStatusCard
        serviceStatus={componentsManager.serviceStatus}
        settings={componentsManager.settings}
        serviceAction={componentsManager.serviceAction}
        serviceBusy={componentsManager.serviceBusy}
        serviceRefreshing={componentsManager.serviceRefreshing}
        updatingComponent={componentsManager.updatingComponent}
        onRefresh={() => void componentsManager.handleRefreshService()}
        onServiceAction={(action) => void componentsManager.handleServiceAction(action)}
      />
    </>
  );
}
