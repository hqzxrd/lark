import { useEffect, useMemo, useState } from "react";
import {
  ArrowCounterClockwise,
  ArrowsClockwise,
  Broadcast,
  Check,
  Copy,
  DownloadSimple,
  FolderOpen,
  GlobeSimple,
  Monitor,
  Moon,
  Network,
  Package,
  Pulse,
  Scroll,
  SlidersHorizontal,
  Sun,
} from "@phosphor-icons/react";
import type { Icon as PhosphorIcon } from "@phosphor-icons/react";
import { optionalModules } from "@modules/optional";
import { useApp } from "@/app/providers";
import {
  larkApi,
  pickExecutableFile,
  pickFolder,
} from "@/shared/api/tauri";
import type {
  ComponentsCheckReport,
  Ipv6Policy,
  ThemeMode,
  UdpDiagnosticsReport,
} from "@/shared/api/types";
import { cn, formatBytes, formatError } from "@/shared/lib/format";
import { Badge } from "@/shared/ui/Badge";
import { Button } from "@/shared/ui/Button";
import { StatusDot } from "@/shared/ui/StatusDot";
import { Switch } from "@/shared/ui/Switch";
import { Tooltip } from "@/shared/ui/Tooltip";

type SettingsTabId =
  | "general"
  | "components"
  | "network"
  | "diagnostics"
  | `module:${string}`;

type ComponentId = "mihomo" | "proxifyre" | "geodb";

function formatVersionBadge(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (/^v?\d/.test(trimmed)) {
    return trimmed.toLowerCase().startsWith("v") ? trimmed : `v${trimmed}`;
  }
  return trimmed;
}

export function SettingsPage() {
  const {
    status,
    settings,
    serviceStatus,
    updatingComponent,
    componentProgress,
    serviceAction,
    runComponentUpdate,
    runServiceAction,
    updateSettings,
    refreshServiceStatus,
    refreshStatus,
    notify,
  } = useApp();

  const [activeTab, setActiveTab] = useState<SettingsTabId>(() =>
    updatingComponent ? "components" : "general"
  );
  const [standardPortInput, setStandardPortInput] = useState(
    String(settings.standardPort)
  );
  const [strictPortInput, setStrictPortInput] = useState(
    String(settings.strictPort)
  );
  const [pickingPath, setPickingPath] = useState<"mihomo" | "proxifyre" | null>(
    null
  );
  const [serviceRefreshing, setServiceRefreshing] = useState(false);

  const [checkingUpdates, setCheckingUpdates] = useState(false);
  const [updatesReport, setUpdatesReport] =
    useState<ComponentsCheckReport | null>(null);

  const [diagRunning, setDiagRunning] = useState(false);
  const [diagReport, setDiagReport] = useState<UdpDiagnosticsReport | null>(
    null
  );
  const [logs, setLogs] = useState<string[]>([]);
  const [logsLoading, setLogsLoading] = useState(false);

  const serviceBusy = serviceAction !== null;

  useEffect(() => {
    setStandardPortInput(String(settings.standardPort));
    setStrictPortInput(String(settings.strictPort));
  }, [settings.standardPort, settings.strictPort]);

  // Always refresh live SCM/ProxiFyre/WFP service status when opening Settings.
  useEffect(() => {
    void refreshServiceStatus().catch(() => {});
  }, [refreshServiceStatus]);

  const settingsModules = useMemo(
    () => optionalModules.filter((m) => Boolean(m.SettingsSection)),
    []
  );

  const loadLogs = async () => {
    if (logsLoading) return;
    setLogsLoading(true);
    try {
      const lines = await larkApi.getLogs();
      setLogs(lines);
    } catch (err) {
      notify(formatError(err), "error");
    } finally {
      setLogsLoading(false);
    }
  };

  useEffect(() => {
    if (activeTab === "diagnostics") {
      void loadLogs();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeTab]);

  const resetPortInput = (field: "standardPort" | "strictPort") => {
    if (field === "standardPort") {
      setStandardPortInput(String(settings.standardPort));
    } else {
      setStrictPortInput(String(settings.strictPort));
    }
  };

  const commitPort = (field: "standardPort" | "strictPort", raw: string) => {
    const trimmed = raw.trim();
    if (!/^\d+$/.test(trimmed)) {
      notify("Порт должен быть числом от 1024 до 65535", "error");
      resetPortInput(field);
      return;
    }
    const parsed = Number(trimmed);
    if (!Number.isInteger(parsed) || parsed < 1024 || parsed > 65535) {
      notify("Порт должен быть от 1024 до 65535", "error");
      resetPortInput(field);
      return;
    }
    const otherPort =
      field === "standardPort" ? settings.strictPort : settings.standardPort;
    if (parsed === otherPort) {
      notify("Порты Standard и Strict должны различаться", "error");
      resetPortInput(field);
      return;
    }
    if (parsed !== settings[field]) {
      void updateSettings({ [field]: parsed });
    } else {
      resetPortInput(field);
    }
  };

  const handlePickMihomo = async () => {
    if (pickingPath !== null) return;
    setPickingPath("mihomo");
    try {
      const path = await pickExecutableFile("Выбрать mihomo.exe");
      if (!path) return;
      await updateSettings({ mihomoPath: path });
      await refreshStatus();
    } catch (err) {
      notify(formatError(err), "error");
    } finally {
      setPickingPath(null);
    }
  };

  const handleResetMihomo = async () => {
    if (pickingPath !== null) return;
    setPickingPath("mihomo");
    try {
      await updateSettings({ mihomoPath: null });
      await refreshStatus();
    } catch (err) {
      notify(formatError(err), "error");
    } finally {
      setPickingPath(null);
    }
  };

  const handlePickProxifyre = async () => {
    if (pickingPath !== null) return;
    setPickingPath("proxifyre");
    try {
      const dir = await pickFolder("Выбрать папку ProxiFyre");
      if (!dir) return;
      await updateSettings({ proxifyreDir: dir });
      await Promise.all([refreshServiceStatus(), refreshStatus()]);
    } catch (err) {
      notify(formatError(err), "error");
    } finally {
      setPickingPath(null);
    }
  };

  const handleResetProxifyre = async () => {
    if (pickingPath !== null) return;
    setPickingPath("proxifyre");
    try {
      await updateSettings({ proxifyreDir: null });
      await Promise.all([refreshServiceStatus(), refreshStatus()]);
    } catch (err) {
      notify(formatError(err), "error");
    } finally {
      setPickingPath(null);
    }
  };

  const handleRefreshService = async () => {
    if (serviceRefreshing) return;
    setServiceRefreshing(true);
    try {
      await Promise.all([refreshServiceStatus(), refreshStatus()]);
    } catch (err) {
      notify(formatError(err), "error");
    } finally {
      setServiceRefreshing(false);
    }
  };

  const handleServiceAction = async (install: boolean) => {
    await runServiceAction(install);
  };

  const handleCheckUpdates = async () => {
    if (checkingUpdates || updatingComponent !== null) return;
    setCheckingUpdates(true);
    try {
      const report = await larkApi.checkComponentUpdates();
      setUpdatesReport(report);
      const hasAnyErr =
        report.mihomo.error && report.proxifyre.error && report.geodb.error;
      if (hasAnyErr) {
        notify(formatError(report.mihomo.error), "error");
      } else {
        notify("Список актуальных версий обновлён", "info");
      }
    } catch (err) {
      notify(formatError(err), "error");
    } finally {
      setCheckingUpdates(false);
    }
  };

  const handleUpdateComponent = async (component: ComponentId) => {
    const ok = await runComponentUpdate(component);
    if (ok && updatesReport) {
      const refreshed = await larkApi.checkComponentUpdates().catch(() => null);
      if (refreshed) setUpdatesReport(refreshed);
    }
  };

  const handleRunDiagnostics = async () => {
    if (diagRunning) return;
    setDiagRunning(true);
    try {
      const report = await larkApi.runUdpDiagnostics();
      setDiagReport(report);
    } catch (err) {
      notify(formatError(err), "error");
    } finally {
      setDiagRunning(false);
    }
  };

  const handleCopyLogs = async () => {
    if (logs.length === 0) return;
    try {
      await navigator.clipboard.writeText(logs.join("\n"));
      notify("Логи скопированы", "ok");
    } catch {
      notify("Не удалось скопировать", "error");
    }
  };

  const svcInstalled = serviceStatus?.installed ?? false;
  const rawProxifyreVersion =
    serviceStatus?.proxifyreInstalled === false
      ? null
      : serviceStatus?.proxifyreVersion || status.proxifyreVersion;
  const proxifyreVersionLabel = formatVersionBadge(rawProxifyreVersion);
  const mihomoVersionLabel = formatVersionBadge(status.mihomoVersion);

  const renderProgressRow = (id: ComponentId) => {
    if (updatingComponent !== id || !componentProgress || componentProgress.component !== id) {
      return null;
    }
    const total = componentProgress.totalBytes;
    const dl = componentProgress.downloadedBytes;
    const pct =
      total && total > 0 ? Math.min(100, Math.round((dl / total) * 100)) : null;

    return (
      <div className="space-y-1.5 pt-2">
        <div className="flex items-center justify-between gap-2 text-[11px] text-[var(--text-secondary)]">
          <span className="truncate">{componentProgress.message}</span>
          {dl > 0 && (
            <span className="shrink-0 font-mono tabular-nums text-[var(--text-muted)]">
              {total
                ? `${formatBytes(dl)} / ${formatBytes(total)} (${pct}%)`
                : formatBytes(dl)}
            </span>
          )}
        </div>
        <div className="h-1 w-full overflow-hidden rounded-full bg-[var(--surface-subtle)]">
          <div
            className={cn(
              "h-full rounded-full bg-[var(--accent)] transition-all duration-150",
              pct === null && "w-1/3 animate-pulse"
            )}
            style={pct !== null ? { width: `${pct}%` } : undefined}
          />
        </div>
      </div>
    );
  };

  const tabs: Array<{
    id: SettingsTabId;
    label: string;
    icon: PhosphorIcon;
  }> = [
    { id: "general", label: "Общие", icon: SlidersHorizontal },
    { id: "components", label: "Компоненты", icon: Package },
    { id: "network", label: "Сеть", icon: Network },
    { id: "diagnostics", label: "Диагностика", icon: Pulse },
    ...settingsModules.map((mod) => ({
      id: `module:${mod.id}` as SettingsTabId,
      label: mod.label,
      icon: GlobeSimple,
    })),
  ];

  const activeModule = activeTab.startsWith("module:")
    ? settingsModules.find((m) => `module:${m.id}` === activeTab) ?? null
    : null;

  const mihomoInfo = updatesReport?.mihomo ?? null;
  const proxifyreInfo = updatesReport?.proxifyre ?? null;
  const geodbInfo = updatesReport?.geodb ?? null;

  return (
    <div className="mx-auto flex h-full w-full max-w-[820px] flex-col gap-3.5 px-5 py-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h1 className="text-[15px] font-semibold tracking-tight text-[var(--text-primary)]">
          Настройки
        </h1>

        <div
          role="tablist"
          aria-label="Разделы настроек"
          className="flex flex-wrap items-center rounded-lg border border-[var(--border)] bg-[var(--surface-subtle)] p-0.5"
        >
          {tabs.map((tab) => {
            const Icon = tab.icon;
            const selected = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={selected}
                onClick={() => setActiveTab(tab.id)}
                className={cn(
                  "inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-[11.5px] font-medium transition-colors cursor-pointer",
                  selected
                    ? "bg-[var(--surface)] text-[var(--text-primary)] shadow-xs"
                    : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                )}
              >
                <Icon weight="duotone" className="h-3.5 w-3.5 shrink-0" />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </div>
      </div>

      <div className="min-h-0 flex-1 space-y-3 overflow-y-auto pr-0.5 pb-4">
        {/* TAB 1: Общие */}
        {activeTab === "general" && (
          <>
            <section className="divide-y divide-[var(--border)] rounded-xl border border-[var(--border)] bg-[var(--surface)]">
              <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
                <Tooltip
                  className="shrink-0"
                  content="Портативная папка хранения settings.json, profiles, apps.json и rules.json"
                >
                  <span className="whitespace-nowrap text-[12.5px] font-medium text-[var(--text-primary)]">
                    Папка конфигурации
                  </span>
                </Tooltip>
                <div className="flex min-w-0 items-center gap-2">
                  <span className="max-w-[360px] truncate font-mono text-[11.5px] text-[var(--text-secondary)]">
                    {status.portableDir || "./config"}
                  </span>
                  <Tooltip
                    content={
                      status.portableWritable
                        ? "Доступ на запись в портативную папку подтверждён"
                        : "Нет прав записи в портативную папку"
                    }
                  >
                    <Badge tone={status.portableWritable ? "ok" : "danger"}>
                      {status.portableWritable ? "Запись OK" : "Только чтение"}
                    </Badge>
                  </Tooltip>
                </div>
              </div>

              <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
                <span className="text-[12.5px] font-medium text-[var(--text-primary)]">
                  Автозапуск с Windows
                </span>
                <Switch
                  checked={settings.autostart}
                  onChange={(autostart) => void updateSettings({ autostart })}
                  size="sm"
                  tone="accent"
                  ariaLabel="Автозапуск с Windows"
                />
              </div>

              <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
                <span className="text-[12.5px] font-medium text-[var(--text-primary)]">
                  Сворачивать в трей
                </span>
                <Switch
                  checked={settings.minimizeToTray}
                  onChange={(minimizeToTray) =>
                    void updateSettings({ minimizeToTray })
                  }
                  size="sm"
                  tone="accent"
                  ariaLabel="Сворачивать в трей"
                />
              </div>

              <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
                <span className="text-[12.5px] font-medium text-[var(--text-primary)]">
                  Тема
                </span>
                <div className="flex items-center rounded-lg border border-[var(--border)] bg-[var(--surface-subtle)] p-0.5">
                  {(
                    [
                      { id: "system", label: "Система", icon: Monitor },
                      { id: "dark", label: "Тёмная", icon: Moon },
                      { id: "light", label: "Светлая", icon: Sun },
                    ] as Array<{
                      id: ThemeMode;
                      label: string;
                      icon: PhosphorIcon;
                    }>
                  ).map((item) => {
                    const Icon = item.icon;
                    const active = settings.theme === item.id;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        onClick={() => void updateSettings({ theme: item.id })}
                        className={cn(
                          "inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-[11.5px] font-medium transition-colors cursor-pointer",
                          active
                            ? "bg-[var(--surface)] text-[var(--text-primary)] shadow-xs"
                            : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                        )}
                      >
                        <Icon weight="duotone" className="h-3.5 w-3.5" />
                        {item.label}
                      </button>
                    );
                  })}
                </div>
              </div>
            </section>
          </>
        )}

        {/* TAB 2: Компоненты и службы */}
        {activeTab === "components" && (
          <>
            <section className="divide-y divide-[var(--border)] rounded-xl border border-[var(--border)] bg-[var(--surface)]">
              <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
                <div className="flex items-center gap-2">
                  <Package weight="duotone" className="h-4 w-4 text-[var(--text-secondary)]" />
                  <span className="text-[12.5px] font-medium text-[var(--text-primary)]">
                    Загрузка и обновление компонентов
                  </span>
                </div>
                <Button
                  variant="secondary"
                  size="xs"
                  loading={checkingUpdates}
                  disabled={updatingComponent !== null}
                  onClick={() => void handleCheckUpdates()}
                >
                  <ArrowsClockwise
                    weight="bold"
                    className={cn("h-3 w-3", checkingUpdates && "animate-spin")}
                  />
                  Проверить обновления
                </Button>
              </div>

              {/* mihomo row */}
              <div className="px-3.5 py-3">
                <div className="flex items-center justify-between gap-3">
                  <div className="min-w-0 flex-1 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-[12.5px] font-medium text-[var(--text-primary)]">
                        Ядро mihomo
                      </span>
                      {mihomoVersionLabel ? (
                        <Badge tone="neutral" mono>
                          {mihomoVersionLabel}
                        </Badge>
                      ) : (
                        <Badge tone="warn">Не найден</Badge>
                      )}
                      {mihomoInfo?.latestVersion &&
                        (mihomoInfo.updateAvailable ? (
                          <Badge tone="ok" mono>
                            → {formatVersionBadge(mihomoInfo.latestVersion)}
                          </Badge>
                        ) : (
                          <Badge tone="ok">
                            <Check className="h-2.5 w-2.5" />
                            Актуально
                          </Badge>
                        ))}
                    </div>
                    <div className="truncate font-mono text-[11px] text-[var(--text-muted)]">
                      {settings.mihomoPath ?? "Портативная папка bin/mihomo.exe"}
                    </div>
                    {mihomoInfo?.error && (
                      <div className="text-[11px] text-[var(--status-warn)]">
                        {formatError(mihomoInfo.error)}
                      </div>
                    )}
                  </div>

                  <div className="flex shrink-0 items-center gap-1.5">
                    {settings.mihomoPath && (
                      <Tooltip content="Сбросить на встроенный bin/mihomo.exe">
                        <Button
                          variant="ghost"
                          size="icon"
                          disabled={
                            pickingPath !== null || updatingComponent !== null
                          }
                          onClick={() => void handleResetMihomo()}
                          aria-label="Сбросить путь mihomo"
                        >
                          <ArrowCounterClockwise weight="bold" className="h-3.5 w-3.5" />
                        </Button>
                      </Tooltip>
                    )}
                    <Tooltip content="Указать локальный файл mihomo.exe вручную">
                      <Button
                        variant="secondary"
                        size="xs"
                        loading={pickingPath === "mihomo"}
                        disabled={
                          pickingPath !== null || updatingComponent !== null
                        }
                        onClick={() => void handlePickMihomo()}
                      >
                        <FolderOpen weight="duotone" className="h-3.5 w-3.5" />
                        Выбрать
                      </Button>
                    </Tooltip>
                    <Button
                      variant={
                        !mihomoVersionLabel || mihomoInfo?.updateAvailable
                          ? "primary"
                          : "secondary"
                      }
                      size="xs"
                      loading={updatingComponent === "mihomo"}
                      disabled={updatingComponent !== null || serviceBusy}
                      onClick={() => void handleUpdateComponent("mihomo")}
                    >
                      <DownloadSimple weight="bold" className="h-3 w-3" />
                      {mihomoVersionLabel ? "Обновить" : "Скачать"}
                    </Button>
                  </div>
                </div>
                {renderProgressRow("mihomo")}
              </div>

              {/* ProxiFyre row */}
              <div className="px-3.5 py-3">
                <div className="flex items-center justify-between gap-3">
                  <div className="min-w-0 flex-1 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-[12.5px] font-medium text-[var(--text-primary)]">
                        ProxiFyre
                      </span>
                      {proxifyreVersionLabel ? (
                        <Badge tone="neutral" mono>
                          {proxifyreVersionLabel}
                        </Badge>
                      ) : (
                        <Badge tone="warn">Не установлен</Badge>
                      )}
                      {proxifyreInfo?.latestVersion &&
                        (proxifyreInfo.updateAvailable ? (
                          <Badge tone="ok" mono>
                            → {formatVersionBadge(proxifyreInfo.latestVersion)}
                          </Badge>
                        ) : (
                          <Badge tone="ok">
                            <Check className="h-2.5 w-2.5" />
                            Актуально
                          </Badge>
                        ))}
                    </div>
                    <div className="truncate font-mono text-[11px] text-[var(--text-muted)]">
                      {settings.proxifyreDir ??
                        "C:\\Program Files\\ProxiFyre (авто)"}
                    </div>
                    {proxifyreInfo?.error && (
                      <div className="text-[11px] text-[var(--status-warn)]">
                        {formatError(proxifyreInfo.error)}
                      </div>
                    )}
                  </div>

                  <div className="flex shrink-0 items-center gap-1.5">
                    {settings.proxifyreDir && (
                      <Tooltip content="Сбросить на автопоиск">
                        <Button
                          variant="ghost"
                          size="icon"
                          disabled={
                            pickingPath !== null || updatingComponent !== null
                          }
                          onClick={() => void handleResetProxifyre()}
                          aria-label="Сбросить путь ProxiFyre"
                        >
                          <ArrowCounterClockwise weight="bold" className="h-3.5 w-3.5" />
                        </Button>
                      </Tooltip>
                    )}
                    <Tooltip content="Указать папку ProxiFyre вручную">
                      <Button
                        variant="secondary"
                        size="xs"
                        loading={pickingPath === "proxifyre"}
                        disabled={
                          pickingPath !== null || updatingComponent !== null
                        }
                        onClick={() => void handlePickProxifyre()}
                      >
                        <FolderOpen weight="duotone" className="h-3.5 w-3.5" />
                        Папка
                      </Button>
                    </Tooltip>
                    <Button
                      variant={
                        !proxifyreVersionLabel || proxifyreInfo?.updateAvailable
                          ? "primary"
                          : "secondary"
                      }
                      size="xs"
                      loading={updatingComponent === "proxifyre"}
                      disabled={updatingComponent !== null || serviceBusy}
                      onClick={() => void handleUpdateComponent("proxifyre")}
                    >
                      <DownloadSimple weight="bold" className="h-3 w-3" />
                      {proxifyreVersionLabel ? "Обновить" : "Установить"}
                    </Button>
                  </div>
                </div>
                {renderProgressRow("proxifyre")}
              </div>

              {/* GeoDB row */}
              <div className="px-3.5 py-3">
                <div className="flex items-center justify-between gap-3">
                  <div className="min-w-0 flex-1 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-[12.5px] font-medium text-[var(--text-primary)]">
                        Geo-базы (RU / Private)
                      </span>
                      {geodbInfo &&
                        (geodbInfo.installedVersion ? (
                          <Badge tone="neutral" mono>
                            {geodbInfo.installedVersion}
                          </Badge>
                        ) : (
                          <Badge tone="warn">Не найдены</Badge>
                        ))}
                      {geodbInfo &&
                        !geodbInfo.error &&
                        (geodbInfo.updateAvailable ? (
                          <Badge
                            tone="ok"
                            mono={Boolean(geodbInfo.latestVersion)}
                          >
                            {geodbInfo.latestVersion
                              ? `→ ${geodbInfo.latestVersion}`
                              : "Доступно обновление"}
                          </Badge>
                        ) : geodbInfo.latestVersion ||
                          geodbInfo.installedVersion ? (
                          <Badge tone="ok">
                            <Check className="h-2.5 w-2.5" />
                            Актуально
                          </Badge>
                        ) : null)}
                    </div>
                    <div className="text-[11px] text-[var(--text-muted)]">
                      geoip.metadb + geosite.dat для обхода RU-доменов и локальных сетей
                    </div>
                    {geodbInfo?.error && (
                      <div className="text-[11px] text-[var(--status-warn)]">
                        {formatError(geodbInfo.error)}
                      </div>
                    )}
                  </div>

                  <div className="flex shrink-0 items-center gap-1.5">
                    <Button
                      variant={
                        (geodbInfo && !geodbInfo.installedVersion) ||
                        geodbInfo?.updateAvailable
                          ? "primary"
                          : "secondary"
                      }
                      size="xs"
                      loading={updatingComponent === "geodb"}
                      disabled={updatingComponent !== null || serviceBusy}
                      onClick={() => void handleUpdateComponent("geodb")}
                    >
                      <DownloadSimple weight="bold" className="h-3 w-3" />
                      {geodbInfo && !geodbInfo.installedVersion
                        ? "Скачать"
                        : "Обновить"}
                    </Button>
                  </div>
                </div>
                {renderProgressRow("geodb")}
              </div>
            </section>

            {/* Privileged Service & Driver */}
            <section className="rounded-xl border border-[var(--border)] bg-[var(--surface)] px-3.5 py-2.5">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2">
                  <Tooltip
                    content={
                      serviceStatus
                        ? `Установлена: ${serviceStatus.installed ? "да" : "нет"} · Запущена: ${serviceStatus.running ? "да" : "нет"} · Канал: ${serviceStatus.pipeConnected ? "подключён" : "нет"} · WFP: ${serviceStatus.wfpDynamicActive ? "активен" : "выкл"}${optionalModules.length > 0 || settings.protectedDns || serviceStatus.activeNrptCount > 0 ? ` · NRPT: ${serviceStatus.activeNrptCount}` : ""}`
                        : "Привилегированная служба для Per-App перехвата, Защищённого DNS и Kill-Switch без постоянного UAC"
                    }
                  >
                    <span className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border)] bg-[var(--surface-subtle)] px-2 py-1 text-[11.5px] font-medium text-[var(--text-primary)]">
                      <StatusDot
                        tone={
                          serviceStatus?.pipeConnected
                            ? "ok"
                            : serviceStatus?.installed
                              ? "warn"
                              : "idle"
                        }
                        size="xs"
                      />
                      lark-service
                    </span>
                  </Tooltip>

                  <Tooltip
                    content={
                      serviceStatus
                        ? `Установлен: ${serviceStatus.proxifyreInstalled ? "да" : "нет"} · Запущен: ${serviceStatus.proxifyreRunning ? "да" : "нет"} · Старт: ${serviceStatus.proxifyreStartType ?? "—"}`
                        : "Служба перехвата сокетов ProxiFyre"
                    }
                  >
                    <span className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border)] bg-[var(--surface-subtle)] px-2 py-1 text-[11.5px] font-medium text-[var(--text-primary)]">
                      <StatusDot
                        tone={
                          serviceStatus?.proxifyreRunning
                            ? "ok"
                            : serviceStatus?.proxifyreInstalled
                              ? "warn"
                              : "idle"
                        }
                        size="xs"
                      />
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
                      <StatusDot
                        tone={serviceStatus?.ndisrdRunning ? "ok" : "idle"}
                        size="xs"
                      />
                      ndisrd
                    </span>
                  </Tooltip>
                </div>

                <div className="flex items-center gap-1.5">
                  <Tooltip content="Обновить статус служб">
                    <Button
                      variant="ghost"
                      size="icon"
                      disabled={
                        serviceRefreshing ||
                        serviceBusy ||
                        updatingComponent !== null
                      }
                      onClick={() => void handleRefreshService()}
                      aria-label="Обновить статус служб"
                    >
                      <ArrowsClockwise
                        weight="bold"
                        className={cn(
                          "h-3.5 w-3.5",
                          serviceRefreshing && "animate-spin"
                        )}
                      />
                    </Button>
                  </Tooltip>

                  {serviceStatus === null ? (
                    <Button variant="secondary" size="xs" disabled loading>
                      Проверка…
                    </Button>
                  ) : svcInstalled ? (
                    <>
                      <Button
                        variant={
                          serviceStatus.pipeConnected ? "secondary" : "primary"
                        }
                        size="xs"
                        loading={serviceAction === "install"}
                        disabled={serviceBusy || updatingComponent !== null}
                        onClick={() => void handleServiceAction(true)}
                      >
                        Переустановить
                      </Button>
                      <Button
                        variant="danger"
                        size="xs"
                        loading={serviceAction === "uninstall"}
                        disabled={serviceBusy || updatingComponent !== null}
                        onClick={() => void handleServiceAction(false)}
                      >
                        Удалить службу
                      </Button>
                    </>
                  ) : (
                    <Button
                      variant="primary"
                      size="xs"
                      loading={serviceAction === "install"}
                      disabled={serviceBusy || updatingComponent !== null}
                      onClick={() => void handleServiceAction(true)}
                    >
                      Установить службу
                    </Button>
                  )}
                </div>
              </div>
            </section>
          </>
        )}

        {/* TAB 3: Сеть */}
        {activeTab === "network" && (
          <section className="divide-y divide-[var(--border)] rounded-xl border border-[var(--border)] bg-[var(--surface)]">
            <div className="flex flex-wrap items-center justify-between gap-3 px-3.5 py-2.5">
              <Tooltip content="Standard — mixed SOCKS5/HTTP порт с правилами маршрутизации; Strict — строго PROXY для приложений с Kill-Switch">
                <span className="text-[12.5px] font-medium text-[var(--text-primary)]">
                  Локальные порты
                </span>
              </Tooltip>

              <div className="flex items-center gap-2">
                <label className="flex items-center gap-1.5 text-[11.5px] text-[var(--text-secondary)]">
                  <span>Standard</span>
                  <input
                    type="number"
                    min={1024}
                    max={65535}
                    value={standardPortInput}
                    onChange={(e) => setStandardPortInput(e.target.value)}
                    onBlur={() => commitPort("standardPort", standardPortInput)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        e.currentTarget.blur();
                      }
                    }}
                    className="h-7 w-[76px] rounded-md border border-[var(--border)] bg-[var(--surface-subtle)] px-2 font-mono text-[12px] tabular-nums text-[var(--text-primary)] focus:border-[var(--border-strong)] focus:outline-none select-text"
                  />
                </label>

                <label className="flex items-center gap-1.5 text-[11.5px] text-[var(--text-secondary)]">
                  <span>Strict</span>
                  <input
                    type="number"
                    min={1024}
                    max={65535}
                    value={strictPortInput}
                    onChange={(e) => setStrictPortInput(e.target.value)}
                    onBlur={() => commitPort("strictPort", strictPortInput)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        e.currentTarget.blur();
                      }
                    }}
                    className="h-7 w-[76px] rounded-md border border-[var(--border)] bg-[var(--surface-subtle)] px-2 font-mono text-[12px] tabular-nums text-[var(--text-primary)] focus:border-[var(--border-strong)] focus:outline-none select-text"
                  />
                </label>
              </div>
            </div>

            <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
              <Tooltip content="Защита от утечек и подвисаний IPv6, если выбранный сервер не поддерживает IPv6">
                <span className="text-[12.5px] font-medium text-[var(--text-primary)]">
                  Политика IPv6
                </span>
              </Tooltip>
              <select
                value={settings.ipv6Policy}
                onChange={(e) =>
                  void updateSettings({
                    ipv6Policy: e.target.value as Ipv6Policy,
                  })
                }
                aria-label="Политика IPv6"
                className="h-7.5 rounded-lg border border-[var(--border)] bg-[var(--surface-subtle)] px-2.5 text-[12px] text-[var(--text-primary)] focus:border-[var(--border-strong)] focus:outline-none cursor-pointer"
              >
                <option value="rejectWhenUnsupported">
                  Авто (откл. без IPv6)
                </option>
                <option value="enable">Разрешить</option>
                <option value="forceReject">Всегда блокировать</option>
              </select>
            </div>

            <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
              <Tooltip content="Блокирует HTTP/3 QUIC (UDP 443), переводя браузеры на быстрый TCP HTTP/2 без потерь пакетов на MTU 1280 (голос Discord и игры не затрагиваются)">
                <span className="text-[12.5px] font-medium text-[var(--text-primary)]">
                  Блокировать QUIC (UDP 443)
                </span>
              </Tooltip>
              <Switch
                checked={settings.blockQuic}
                onChange={(blockQuic) => void updateSettings({ blockQuic })}
                size="sm"
                tone="ok"
                ariaLabel="Блокировать QUIC UDP 443"
              />
            </div>

            <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
              <Tooltip content="Привязывает туннель mihomo и публичный прямой трафик (RU → Direct) напрямую к физическому адаптеру (Wi-Fi / Ethernet), исключая утечку в сторонние и корпоративные VPN">
                <span className="text-[12.5px] font-medium text-[var(--text-primary)]">
                  Привязывать к физическому адаптеру
                </span>
              </Tooltip>
              <Switch
                checked={settings.bindPhysicalInterface}
                onChange={(bindPhysicalInterface) =>
                  void updateSettings({ bindPhysicalInterface })
                }
                size="sm"
                tone="ok"
                ariaLabel="Привязывать к физическому адаптеру"
              />
            </div>

            <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
              <Tooltip content="Шифрует системные DNS-запросы через локальный DoH-резолвер mihomo (127.0.0.1:53 + Windows NRPT) на время подключения VPN, защищая от перехвата и DNS-заглушек провайдера (требуется lark-service)">
                <span className="text-[12.5px] font-medium text-[var(--text-primary)]">
                  Защищённый DNS (DoH)
                </span>
              </Tooltip>
              <Switch
                checked={settings.protectedDns}
                onChange={(protectedDns) =>
                  void updateSettings({ protectedDns })
                }
                size="sm"
                tone="ok"
                ariaLabel="Защищённый DNS (DoH)"
              />
            </div>
          </section>
        )}

        {/* TAB 4: Диагностика и журнал */}
        {activeTab === "diagnostics" && (
          <section className="divide-y divide-[var(--border)] rounded-xl border border-[var(--border)] bg-[var(--surface)]">
            <div className="space-y-2.5 px-3.5 py-2.5">
              <div className="flex items-center justify-between gap-3">
                <Tooltip content="Проверка SOCKS5 UDP Associate, прохождения пакетов MTU 1200/1350/1400 и типа NAT">
                  <div className="flex items-center gap-2">
                    <Broadcast weight="duotone" className="h-4 w-4 text-[var(--text-secondary)]" />
                    <span className="text-[12.5px] font-medium text-[var(--text-primary)]">
                      Диагностика UDP / MTU / NAT
                    </span>
                  </div>
                </Tooltip>

                <Button
                  variant="secondary"
                  size="xs"
                  loading={diagRunning}
                  onClick={() => void handleRunDiagnostics()}
                >
                  Проверить
                </Button>
              </div>

              {diagReport && (
                <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                  <Badge tone={diagReport.socksReachable ? "ok" : "danger"} mono>
                    SOCKS5 {diagReport.socksReachable ? "OK" : "FAIL"}
                  </Badge>
                  <Badge tone={diagReport.mtu1200Ok ? "ok" : "danger"} mono>
                    MTU 1200 {diagReport.mtu1200Ok ? "OK" : "FAIL"}
                  </Badge>
                  <Badge tone={diagReport.mtu1350Ok ? "ok" : "warn"} mono>
                    MTU 1350 {diagReport.mtu1350Ok ? "OK" : "FAIL"}
                  </Badge>
                  <Badge tone={diagReport.mtu1400Ok ? "ok" : "warn"} mono>
                    MTU 1400 {diagReport.mtu1400Ok ? "OK" : "FAIL"}
                  </Badge>
                  <Tooltip
                    content={
                      <div className="space-y-1">
                        <div>NAT: {diagReport.natType}</div>
                        {diagReport.mappedAddress && (
                          <div className="font-mono text-[11px]">
                            Mapped: {diagReport.mappedAddress}
                          </div>
                        )}
                        {(diagReport.notes ?? []).map((n, idx) => (
                          <div key={idx} className="opacity-80">
                            {n}
                          </div>
                        ))}
                      </div>
                    }
                  >
                    <Badge tone="accent" mono>
                      NAT: {diagReport.natType}
                    </Badge>
                  </Tooltip>
                </div>
              )}
            </div>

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
                      onClick={() => void handleCopyLogs()}
                      aria-label="Скопировать журнал"
                    >
                      <Copy weight="duotone" className="h-3.5 w-3.5" />
                    </Button>
                  </Tooltip>
                  <Tooltip content="Обновить журнал">
                    <Button
                      variant="ghost"
                      size="icon"
                      disabled={logsLoading}
                      onClick={() => void loadLogs()}
                      aria-label="Обновить журнал"
                    >
                      <ArrowsClockwise
                        weight="bold"
                        className={cn(
                          "h-3.5 w-3.5",
                          logsLoading && "animate-spin"
                        )}
                      />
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
          </section>
        )}

        {/* Dynamic Optional Module Tab (only compiled in feature builds) */}
        {activeModule?.SettingsSection && <activeModule.SettingsSection />}
      </div>
    </div>
  );
}
