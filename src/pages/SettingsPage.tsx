import { optionalModules } from "@modules/optional";
import {
  GlobeSimple,
  Network,
  Package,
  type Icon as PhosphorIcon,
  Pulse,
  SlidersHorizontal,
} from "@phosphor-icons/react";
import { useEffect, useMemo, useState } from "react";
import { useVpn } from "@/app/runtime";
import { cn } from "@/shared/lib/format";
import { ComponentsTab } from "./settings/ComponentsTab";
import { DiagnosticsTab } from "./settings/DiagnosticsTab";
import { GeneralTab } from "./settings/GeneralTab";
import { NetworkTab } from "./settings/NetworkTab";
import { useComponentsManager } from "./settings/useComponentsManager";
import { useSettingsDiagnostics } from "./settings/useSettingsDiagnostics";

type SettingsTabId = "general" | "components" | "network" | "diagnostics" | `module:${string}`;

export function SettingsPage() {
  const { updatingComponent, refreshServiceStatus } = useVpn();

  const [activeTab, setActiveTab] = useState<SettingsTabId>(() => (updatingComponent ? "components" : "general"));

  const componentsManager = useComponentsManager();
  const diagnostics = useSettingsDiagnostics();
  const { loadLogs } = diagnostics;

  // Always refresh live SCM/ProxiFyre/WFP service status when opening Settings.
  useEffect(() => {
    void refreshServiceStatus().catch(() => {
      // Best-effort live status refresh when entering Settings.
    });
  }, [refreshServiceStatus]);

  useEffect(() => {
    if (activeTab === "diagnostics") {
      void loadLogs();
    }
  }, [activeTab, loadLogs]);

  const settingsModules = useMemo(() => optionalModules.filter((m) => Boolean(m.SettingsSection)), []);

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
    ? (settingsModules.find((m) => `module:${m.id}` === activeTab) ?? null)
    : null;

  return (
    <div className="mx-auto flex h-full w-full max-w-[820px] flex-col gap-3.5 px-5 py-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h1 className="text-[15px] font-semibold tracking-tight text-[var(--text-primary)]">Настройки</h1>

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
                    : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]",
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
        {activeTab === "general" && <GeneralTab />}
        {activeTab === "components" && <ComponentsTab componentsManager={componentsManager} />}
        {activeTab === "network" && <NetworkTab />}
        {activeTab === "diagnostics" && <DiagnosticsTab diagnostics={diagnostics} />}
        {activeModule?.SettingsSection && <activeModule.SettingsSection />}
      </div>
    </div>
  );
}
