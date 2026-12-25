import { useCallback, useState } from "react";
import { AppProvider, type PageId, useUi } from "@/app/runtime";
import { AppsPage } from "@/pages/AppsPage";
import { ConnectionsPage } from "@/pages/ConnectionsPage";
import { DashboardPage } from "@/pages/DashboardPage";
import { RulesPage } from "@/pages/RulesPage";
import { ServersPage } from "@/pages/ServersPage";
import { SettingsPage } from "@/pages/SettingsPage";
import { ErrorBoundary } from "@/shared/ui/ErrorBoundary";
import { getNavLabel, Sidebar } from "./layout/Sidebar";
import { useAppShortcuts } from "./layout/useAppShortcuts";
import { useWindowChrome } from "./layout/useWindowChrome";
import { WindowResizeHandles, WindowTitlebar } from "./layout/WindowChrome";

function renderActivePage(page: PageId) {
  switch (page) {
    case "dashboard":
      return <DashboardPage />;
    case "apps":
      return <AppsPage />;
    case "servers":
      return <ServersPage />;
    case "rules":
      return <RulesPage />;
    case "connections":
      return <ConnectionsPage />;
    case "settings":
      return <SettingsPage />;
  }
}

function AppShell() {
  const { page, setPage } = useUi();
  const [healthOpen, setHealthOpen] = useState(false);
  const chrome = useWindowChrome();

  const closeHealth = useCallback(() => {
    setHealthOpen(false);
  }, []);

  useAppShortcuts({
    setPage,
    onDismissOverlays: closeHealth,
  });

  const activeNavLabel = getNavLabel(page);

  return (
    <div
      data-window-focused={chrome.windowFocused ? "true" : "false"}
      className="relative flex h-screen w-screen overflow-hidden bg-[var(--bg)] text-[var(--text-primary)]"
    >
      <WindowResizeHandles isMaximized={chrome.isMaximized} onResizeEdge={chrome.startResizeEdge} />

      <Sidebar healthOpen={healthOpen} setHealthOpen={setHealthOpen} />

      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        <WindowTitlebar
          isMaximized={chrome.isMaximized}
          onMinimize={chrome.minimize}
          onToggleMaximize={chrome.toggleMaximize}
          onClose={chrome.close}
        />

        <main className="lark-dimmable min-h-0 min-w-0 flex-1 overflow-hidden">
          <ErrorBoundary
            resetKey={page}
            title={`Ошибка на вкладке «${activeNavLabel}»`}
            onGoHome={page !== "dashboard" ? () => setPage("dashboard") : undefined}
          >
            <div key={page} className="animate-lark-tab h-full w-full">
              {renderActivePage(page)}
            </div>
          </ErrorBoundary>
        </main>
      </div>
    </div>
  );
}

export function App() {
  return (
    <ErrorBoundary fullScreen title="Ошибка интерфейса Lark">
      <AppProvider>
        <AppShell />
      </AppProvider>
    </ErrorBoundary>
  );
}

export default App;
