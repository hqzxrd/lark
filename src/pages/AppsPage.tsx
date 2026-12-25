import { AppWindow, CircleNotch } from "@phosphor-icons/react";
import { AppRow } from "@/entities/app-process/AppRow";
import { EmptyState } from "@/shared/ui/EmptyState";
import { AppsToolbar } from "./apps/AppsToolbar";
import { useAppsManager } from "./apps/useAppsManager";

export function AppsPage() {
  const appsManager = useAppsManager();

  const renderAppsList = () => {
    if (appsManager.refreshing && appsManager.entries.length === 0) {
      return (
        <EmptyState
          icon={<CircleNotch weight="bold" className="h-5 w-5 animate-spin" />}
          title="Сканирование запущенных приложений…"
        />
      );
    }
    if (appsManager.filtered.length === 0) {
      return <EmptyState icon={<AppWindow weight="duotone" className="h-5 w-5" />} title="Приложения не найдены" />;
    }
    return appsManager.filtered.map((entry) => (
      <AppRow
        key={entry.key}
        entry={entry}
        busy={appsManager.busyAppKeys.has(entry.key)}
        folderScope={entry.ruleId ? (appsManager.folderScopesByRuleId[entry.ruleId] ?? null) : null}
        onToggleVpn={appsManager.handleToggleVpn}
        onToggleKillSwitch={appsManager.handleToggleKillSwitch}
        onTogglePersistent={appsManager.handleTogglePersistent}
        onToggleTcpOnly={appsManager.handleToggleTcpOnly}
        onExpandToFolder={appsManager.handleExpandToFolder}
        onNarrowToFile={appsManager.handleNarrowToFile}
        onRemoveRule={appsManager.handleRemoveRule}
      />
    ));
  };

  return (
    <div className="mx-auto flex h-full w-full max-w-[820px] flex-col gap-3.5 px-5 py-4">
      <AppsToolbar
        activeCount={appsManager.activeCount}
        totalCount={appsManager.entries.length}
        isApplying={appsManager.busyAppKeys.size > 0 || appsManager.applyingChanges}
        refreshing={appsManager.refreshing}
        query={appsManager.query}
        filter={appsManager.filter}
        onQueryChange={appsManager.setQuery}
        onFilterChange={appsManager.setFilter}
        onRefresh={() => void appsManager.loadRunning()}
        onAppAdded={appsManager.handleAppAdded}
        onError={(msg) => appsManager.notify(msg, "error")}
      />

      <div className="min-h-0 flex-1 space-y-1.5 overflow-y-auto pr-0.5 pb-2">{renderAppsList()}</div>
    </div>
  );
}
