import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { getCurrentWindow } from "@tauri-apps/api/window";
import {
  AppWindow,
  Check,
  Copy,
  CopySimple,
  GitBranch,
  HardDrives,
  Minus,
  Pulse,
  SlidersHorizontal,
  Square,
  SquaresFour,
  Warning,
  X,
} from "@phosphor-icons/react";
import type { Icon as PhosphorIcon } from "@phosphor-icons/react";
import {
  AppProvider,
  useApp,
  useConnectionsCount,
  type PageId,
} from "@/app/providers";
import { AppsPage } from "@/pages/AppsPage";
import { ConnectionsPage } from "@/pages/ConnectionsPage";
import { DashboardPage } from "@/pages/DashboardPage";
import { RulesPage } from "@/pages/RulesPage";
import { ServersPage } from "@/pages/ServersPage";
import { SettingsPage } from "@/pages/SettingsPage";
import { cn, formatError, formatLatency } from "@/shared/lib/format";
import { ErrorBoundary } from "@/shared/ui/ErrorBoundary";
import { LarkMark } from "@/shared/ui/LarkMark";
import { StatusDot, type StatusDotTone } from "@/shared/ui/StatusDot";

interface NavItem {
  id: PageId;
  label: string;
  icon: PhosphorIcon;
  badge?: number;
}

const TAB_ORDER: PageId[] = [
  "dashboard",
  "apps",
  "servers",
  "rules",
  "connections",
  "settings",
];

function ConnectionsNavBadge() {
  const count = useConnectionsCount();
  if (count <= 0) return null;
  return (
    <span className="font-mono text-[11px] tabular-nums text-[var(--text-muted)]">
      {count}
    </span>
  );
}

function AppShell() {
  const {
    page,
    setPage,
    status,
    settings,
    profiles,
    appRules,
    networkRules,
    applyingChanges,
    togglingVpn,
    switchingProfileId,
    toggleVpn,
  } = useApp();

  const [healthOpen, setHealthOpen] = useState(false);
  const [windowFocused, setWindowFocused] = useState(true);
  const [isMaximized, setIsMaximized] = useState(false);
  const [copiedPort, setCopiedPort] = useState(false);
  const [pillStyle, setPillStyle] = useState<{ top: number; height: number } | null>(
    null
  );

  const footerRef = useRef<HTMLDivElement | null>(null);
  const navRef = useRef<HTMLElement | null>(null);
  const navBtnRefs = useRef<Partial<Record<PageId, HTMLButtonElement | null>>>({});
  const copyTimerRef = useRef<number | null>(null);

  // Track native OS window focus & maximize state via Tauri events (avoids DOM focus/blur desync)
  useEffect(() => {
    let disposed = false;
    let resizeTimer: number | null = null;
    const unlisteners: Array<() => void> = [];

    const syncMaximized = () => {
      try {
        void getCurrentWindow()
          .isMaximized()
          .then((val) => {
            if (!disposed) setIsMaximized(val);
          })
          .catch(() => {});
      } catch {
        // Ignore outside Tauri runtime
      }
    };

    try {
      const win = getCurrentWindow();
      void win
        .isFocused()
        .then((val) => {
          if (!disposed) setWindowFocused(val);
        })
        .catch(() => {});
      syncMaximized();

      void win
        .onFocusChanged(({ payload }) => {
          if (!disposed) setWindowFocused(payload);
        })
        .then((fn) => {
          if (disposed) fn();
          else unlisteners.push(fn);
        })
        .catch(() => {});

      void win
        .onResized(() => {
          if (resizeTimer !== null) window.clearTimeout(resizeTimer);
          resizeTimer = window.setTimeout(() => {
            resizeTimer = null;
            syncMaximized();
          }, 80);
        })
        .then((fn) => {
          if (disposed) fn();
          else unlisteners.push(fn);
        })
        .catch(() => {});
    } catch {
      // Browser/mock fallback
      const onFocus = () => setWindowFocused(true);
      const onBlur = () => setWindowFocused(false);
      window.addEventListener("focus", onFocus);
      window.addEventListener("blur", onBlur);
      unlisteners.push(() => {
        window.removeEventListener("focus", onFocus);
        window.removeEventListener("blur", onBlur);
      });
    }

    return () => {
      disposed = true;
      if (resizeTimer !== null) window.clearTimeout(resizeTimer);
      unlisteners.forEach((fn) => fn());
    };
  }, []);

  // Silent desktop keyboard shortcuts (Alt+1..6, / incl. Russian layout, Esc)
  useEffect(() => {
    const onPointerDown = (e: MouseEvent) => {
      if (footerRef.current && !footerRef.current.contains(e.target as Node)) {
        setHealthOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setHealthOpen(false);
        return;
      }
      if (document.querySelector('[role="dialog"]')) {
        return;
      }
      if (
        e.altKey &&
        !e.shiftKey &&
        !e.ctrlKey &&
        !e.metaKey &&
        e.key >= "1" &&
        e.key <= "6"
      ) {
        const target = TAB_ORDER[Number(e.key) - 1];
        if (target) {
          e.preventDefault();
          // Blur any active input so onBlur commits edits before unmounting the tab
          if (document.activeElement instanceof HTMLElement) {
            document.activeElement.blur();
          }
          setHealthOpen(false);
          setPage(target);
        }
        return;
      }
      if (
        !e.shiftKey &&
        !e.ctrlKey &&
        !e.altKey &&
        !e.metaKey &&
        (e.key === "/" || e.code === "Slash") &&
        document.activeElement?.tagName !== "INPUT" &&
        document.activeElement?.tagName !== "TEXTAREA" &&
        document.activeElement?.tagName !== "SELECT"
      ) {
        const searchEl = document.querySelector<HTMLInputElement>(
          "[data-lark-search='true']"
        );
        if (searchEl) {
          e.preventDefault();
          searchEl.focus();
        }
      }
    };
    window.addEventListener("mousedown", onPointerDown);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("mousedown", onPointerDown);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [setPage]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const updateSlidePill = useCallback(() => {
    const btn = navBtnRefs.current[page];
    if (!btn) return;
    setPillStyle({ top: btn.offsetTop, height: btn.offsetHeight });
  }, [page]);

  useLayoutEffect(() => {
    updateSlidePill();
  }, [updateSlidePill]);

  useEffect(() => {
    const navEl = navRef.current;
    if (!navEl || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(() => updateSlidePill());
    ro.observe(navEl);
    return () => ro.disconnect();
  }, [updateSlidePill]);

  const activeAppsCount = useMemo(
    () => appRules.filter((r) => r.enabled).length,
    [appRules]
  );

  const activeProfile = useMemo(() => {
    const primaryId = status.activeProfileId ?? settings.activeProfileId;
    if (!primaryId) return null;
    return profiles.find((p) => p.id === primaryId) ?? null;
  }, [profiles, settings.activeProfileId, status.activeProfileId]);

  const navItems: NavItem[] = [
    { id: "dashboard", label: "Главная", icon: SquaresFour },
    {
      id: "apps",
      label: "Приложения",
      icon: AppWindow,
      badge: activeAppsCount > 0 ? activeAppsCount : undefined,
    },
    {
      id: "servers",
      label: "Серверы",
      icon: HardDrives,
      badge: profiles.length > 0 ? profiles.length : undefined,
    },
    {
      id: "rules",
      label: "Правила",
      icon: GitBranch,
      badge: networkRules.length > 0 ? networkRules.length : undefined,
    },
    { id: "connections", label: "Соединения", icon: Pulse },
    { id: "settings", label: "Настройки", icon: SlidersHorizontal },
  ];

  const warnings = Array.isArray(status.warnings) ? status.warnings : [];

  const hasErrorWarning =
    status.state === "error" || warnings.some((w) => w.severity === "error");

  const hasWarn =
    status.state === "degraded" || warnings.some((w) => w.severity === "warn");

  const brandDotColor =
    status.state === "connected"
      ? "var(--accent)"
      : status.state === "connecting" || status.state === "degraded"
        ? "var(--status-warn)"
        : status.state === "error"
          ? "var(--status-danger)"
          : "var(--text-muted)";

  const footerTone: StatusDotTone = hasErrorWarning
    ? "danger"
    : applyingChanges || status.state === "connecting"
      ? "connecting"
      : hasWarn
        ? "warn"
        : status.state === "connected"
          ? "accent"
          : "idle";

  const footerLabel = hasErrorWarning
    ? "Ошибка"
    : applyingChanges
      ? "Применение…"
      : status.state === "connecting"
        ? "Подключение…"
        : status.state === "degraded"
          ? "Ограничено"
          : warnings.length > 0
            ? `Статус (${warnings.length})`
            : status.state === "connected" && activeProfile
              ? activeProfile.name
              : status.state === "connected"
                ? "Активен"
                : "Готов";

  const activeNavLabel =
    navItems.find((item) => item.id === page)?.label ?? "Lark";

  const isConnectedOrDegraded =
    status.state === "connected" || status.state === "degraded";
  const footerVpnDisabled =
    togglingVpn || switchingProfileId !== null || status.state === "connecting";

  const handleWindowMinimize = () => {
    try {
      void getCurrentWindow().minimize();
    } catch {
      // Ignore outside Tauri runtime
    }
  };

  const handleWindowMaximize = () => {
    try {
      void getCurrentWindow().toggleMaximize();
    } catch {
      // Ignore outside Tauri runtime
    }
  };

  const handleWindowClose = () => {
    try {
      void getCurrentWindow().close();
    } catch {
      // Ignore outside Tauri runtime
    }
  };

  const handleResizeEdge = (dir: "North" | "NorthWest" | "NorthEast") => {
    if (isMaximized) return;
    try {
      void getCurrentWindow().startResizeDragging(dir);
    } catch {
      // Ignore outside Tauri runtime
    }
  };

  const handleCopyStandardPort = async () => {
    const addr = `127.0.0.1:${status.standardPort}`;
    try {
      await navigator.clipboard.writeText(addr);
      setCopiedPort(true);
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = window.setTimeout(() => {
        setCopiedPort(false);
        copyTimerRef.current = null;
      }, 1200);
    } catch {
      // Do not show checkmark if clipboard write failed
    }
  };

  return (
    <div
      data-window-focused={windowFocused ? "true" : "false"}
      className="relative flex h-screen w-screen overflow-hidden bg-[var(--bg)] text-[var(--text-primary)]"
    >
      {/* Windows 11 top-edge & top-corner resize hit-strips (disabled when maximized) */}
      {!isMaximized && (
        <>
          <div
            aria-hidden="true"
            onMouseDown={(e) => {
              if (e.button === 0) handleResizeEdge("NorthWest");
            }}
            className="fixed top-0 left-0 z-40 h-[6px] w-[6px] cursor-nw-resize"
          />
          <div
            aria-hidden="true"
            onMouseDown={(e) => {
              if (e.button === 0) handleResizeEdge("North");
            }}
            className="fixed top-0 right-[6px] left-[6px] z-40 h-[4px] cursor-n-resize"
          />
          <div
            aria-hidden="true"
            onMouseDown={(e) => {
              if (e.button === 0) handleResizeEdge("NorthEast");
            }}
            className="fixed top-0 right-0 z-40 h-[6px] w-[6px] cursor-ne-resize"
          />
        </>
      )}

      {/* Left Navigation Rail (z-20 so health popover always renders above <main>) */}
      <aside className="lark-dimmable relative z-20 flex w-[198px] shrink-0 flex-col justify-between border-r border-[var(--border)] bg-[var(--rail)] pb-3">
        <div>
          {/* Flush full-width drag header matching right <header h-9> seamlessly */}
          <div
            data-tauri-drag-region
            className="flex h-9 items-center px-5 select-none"
          >
            <div className="pointer-events-none flex items-center gap-2">
              <LarkMark
                accentFeather
                className="h-[18px] w-[18px] text-[var(--text-primary)]"
              />
              <span className="font-mono text-[15px] font-medium tracking-[-0.03em] text-[var(--text-primary)]">
                lark
                <span
                  className="transition-colors duration-200"
                  style={{ color: brandDotColor }}
                >
                  .
                </span>
              </span>
            </div>
          </div>

          {/* Nav Links with Smooth Sliding Highlight Pill */}
          <nav
            ref={navRef}
            className="relative mt-3 space-y-0.5 px-3"
            aria-label="Навигация"
          >
            {pillStyle && (
              <div
                aria-hidden="true"
                className="lark-slide-pill pointer-events-none absolute top-0 right-3 left-3 rounded-lg bg-[var(--surface-hover)]"
                style={{
                  transform: `translateY(${pillStyle.top}px)`,
                  height: `${pillStyle.height}px`,
                }}
              >
                <span className="absolute top-2 bottom-2 left-1.5 w-0.5 rounded-full bg-[var(--accent)]" />
              </div>
            )}

            {navItems.map((item) => {
              const Icon = item.icon;
              const active = page === item.id;
              return (
                <button
                  key={item.id}
                  ref={(el) => {
                    navBtnRefs.current[item.id] = el;
                  }}
                  type="button"
                  onClick={() => setPage(item.id)}
                  className={cn(
                    "relative z-10 flex w-full items-center justify-between rounded-lg px-3 py-2 text-[12.5px] font-medium transition-colors duration-140 cursor-pointer",
                    active
                      ? "text-[var(--text-primary)]"
                      : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                  )}
                >
                  <span className="flex items-center gap-2.5">
                    <Icon
                      weight="duotone"
                      className={cn(
                        "h-[15px] w-[15px] shrink-0 transition-colors",
                        active
                          ? "text-[var(--text-primary)]"
                          : "text-[var(--text-muted)]"
                      )}
                    />
                    <span>{item.label}</span>
                  </span>

                  {item.id === "connections" ? (
                    <ConnectionsNavBadge />
                  ) : item.badge !== undefined ? (
                    <span className="font-mono text-[11px] tabular-nums text-[var(--text-muted)]">
                      {item.badge}
                    </span>
                  ) : null}
                </button>
              );
            })}
          </nav>
        </div>

        {/* Rail Footer: Status, Health Popover, Port Copy & Quick VPN Toggle */}
        <div
          ref={footerRef}
          className="relative mx-3 border-t border-[var(--border)] pt-2.5"
        >
          <button
            type="button"
            onClick={() => setHealthOpen((prev) => !prev)}
            className={cn(
              "flex w-full items-center justify-between gap-2 rounded-lg px-2 py-1.5 text-[11.5px] font-medium transition-colors cursor-pointer",
              hasErrorWarning
                ? "bg-[var(--status-danger)]/10 text-[var(--status-danger)] hover:bg-[var(--status-danger)]/15"
                : hasWarn
                  ? "bg-[var(--status-warn)]/10 text-[var(--status-warn)] hover:bg-[var(--status-warn)]/15"
                  : "text-[var(--text-secondary)] hover:bg-[var(--surface-hover)] hover:text-[var(--text-primary)]"
            )}
          >
            <span className="flex min-w-0 items-center gap-2">
              <StatusDot tone={footerTone} pulse={applyingChanges} size="xs" />
              <span className="truncate">{footerLabel}</span>
            </span>

            {hasErrorWarning || warnings.length > 0 ? (
              <Warning weight="bold" className="h-3.5 w-3.5 shrink-0" />
            ) : status.state === "connected" && activeProfile ? (
              <span className="shrink-0 font-mono text-[10.5px] tabular-nums text-[var(--text-muted)]">
                {formatLatency(activeProfile.latencyMs)}
              </span>
            ) : null}
          </button>

          {healthOpen && (
            <div className="animate-lark-pop absolute bottom-full left-0 z-40 mb-2 max-h-[380px] w-[264px] space-y-2.5 overflow-y-auto rounded-xl border border-[var(--border-strong)] bg-[var(--surface)] p-3 shadow-2xl">
              <div className="space-y-1.5 text-[11.5px]">
                <div className="flex items-center justify-between">
                  <span className="text-[var(--text-secondary)]">mihomo</span>
                  <span className="flex items-center gap-1.5 font-mono text-[var(--text-primary)]">
                    <StatusDot
                      tone={status.mihomoRunning ? "ok" : "idle"}
                      size="xs"
                    />
                    {status.mihomoVersion ?? (status.mihomoRunning ? "ON" : "OFF")}
                  </span>
                </div>

                <div className="flex items-center justify-between">
                  <span className="text-[var(--text-secondary)]">
                    Перехватчик
                  </span>
                  <span className="flex items-center gap-1.5 font-mono text-[var(--text-primary)]">
                    <StatusDot
                      tone={status.interceptorActive ? "ok" : "idle"}
                      size="xs"
                    />
                    {status.interceptorActive ? "ON" : "OFF"}
                  </span>
                </div>

                <div className="flex items-center justify-between">
                  <span className="text-[var(--text-secondary)]">Служба</span>
                  <span className="flex items-center gap-1.5 font-mono text-[var(--text-primary)]">
                    <StatusDot
                      tone={status.serviceConnected ? "ok" : "warn"}
                      size="xs"
                    />
                    {status.serviceConnected ? "OK" : "OFF"}
                  </span>
                </div>

                <div className="flex items-center justify-between">
                  <span className="text-[var(--text-secondary)]">
                    Kill-Switch
                  </span>
                  <span className="flex items-center gap-1.5 font-mono text-[var(--text-primary)]">
                    <StatusDot
                      tone={status.killSwitchActive ? "warn" : "idle"}
                      size="xs"
                    />
                    {status.killSwitchActive ? "ON" : "OFF"}
                  </span>
                </div>

                <div className="flex items-center justify-between border-t border-[var(--border)] pt-1.5">
                  <span className="text-[var(--text-secondary)]">Прокси</span>
                  <button
                    type="button"
                    onClick={() => void handleCopyStandardPort()}
                    title={`Скопировать 127.0.0.1:${status.standardPort}`}
                    className="inline-flex items-center gap-1.5 rounded px-1.5 py-0.5 font-mono text-[11px] tabular-nums text-[var(--text-primary)] transition-colors hover:bg-[var(--surface-hover)] cursor-pointer"
                  >
                    <span>:{status.standardPort}</span>
                    <span className="inline-flex h-3 w-3 items-center justify-center">
                      {copiedPort ? (
                        <Check
                          weight="bold"
                          className="h-3 w-3 text-[var(--status-ok)]"
                        />
                      ) : (
                        <Copy className="h-3 w-3 text-[var(--text-muted)]" />
                      )}
                    </span>
                  </button>
                </div>
              </div>

              {status.lastError && (
                <div className="rounded-lg border border-[var(--status-danger)]/30 bg-[var(--status-danger)]/10 px-2.5 py-1.5 text-[11px] break-words text-[var(--status-danger)]">
                  {formatError(status.lastError)}
                </div>
              )}

              {warnings.length > 0 && (
                <div className="space-y-1.5 border-t border-[var(--border)] pt-2">
                  {warnings.map((w, idx) => (
                    <div
                      key={`${w.code}-${w.title}-${idx}`}
                      className="flex items-start gap-2"
                    >
                      <StatusDot
                        tone={
                          w.severity === "error"
                            ? "danger"
                            : w.severity === "warn"
                              ? "warn"
                              : "ok"
                        }
                        size="xs"
                        className="mt-1.5"
                      />
                      <div className="min-w-0 break-words">
                        <div className="text-[11.5px] font-medium text-[var(--text-primary)]">
                          {w.title}
                        </div>
                        <div className="text-[11px] text-[var(--text-secondary)]">
                          {formatError(w.detail)}
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {profiles.length > 0 && (
                <div className="border-t border-[var(--border)] pt-2">
                  <button
                    type="button"
                    disabled={footerVpnDisabled}
                    onClick={() => {
                      setHealthOpen(false);
                      void toggleVpn();
                    }}
                    className={cn(
                      "flex w-full items-center justify-center rounded-lg py-1.5 text-[11.5px] font-medium transition-colors cursor-pointer disabled:opacity-45 disabled:pointer-events-none",
                      isConnectedOrDegraded
                        ? "bg-[var(--surface-hover)] text-[var(--text-primary)] hover:bg-[var(--border-strong)]/40"
                        : "bg-[var(--accent)] text-[var(--accent-fg)] hover:brightness-110"
                    )}
                  >
                    {isConnectedOrDegraded
                      ? "Отключить туннель"
                      : "Подключить туннель"}
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
      </aside>

      {/* Right Side: Integrated Custom Titlebar + Main Workspace */}
      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        {/* Seamless Custom Titlebar (flush top-right controls satisfy Fitts's Law when maximized) */}
        <header
          data-tauri-drag-region
          className="flex h-9 shrink-0 items-stretch justify-end select-none"
        >
          <div className="lark-win-controls flex items-stretch text-[var(--text-muted)] transition-opacity">
            <button
              type="button"
              onClick={handleWindowMinimize}
              aria-label="Свернуть"
              className="flex h-9 w-11 items-center justify-center transition-colors hover:bg-[var(--surface-hover)] hover:text-[var(--text-primary)] cursor-pointer"
            >
              <Minus weight="bold" className="h-3 w-3" />
            </button>
            <button
              type="button"
              onClick={handleWindowMaximize}
              aria-label={isMaximized ? "Восстановить" : "Развернуть"}
              className="flex h-9 w-11 items-center justify-center transition-colors hover:bg-[var(--surface-hover)] hover:text-[var(--text-primary)] cursor-pointer"
            >
              {isMaximized ? (
                <CopySimple weight="regular" className="h-3 w-3" />
              ) : (
                <Square weight="regular" className="h-2.5 w-2.5" />
              )}
            </button>
            <button
              type="button"
              onClick={handleWindowClose}
              aria-label="Закрыть"
              className="flex h-9 w-11 items-center justify-center transition-colors hover:bg-[var(--accent)] hover:text-[var(--accent-fg)] cursor-pointer"
            >
              <X weight="bold" className="h-3 w-3" />
            </button>
          </div>
        </header>

        {/* Main Content Area */}
        <main className="lark-dimmable min-h-0 min-w-0 flex-1 overflow-hidden">
          <ErrorBoundary
            resetKey={page}
            title={`Ошибка на вкладке «${activeNavLabel}»`}
            onGoHome={page !== "dashboard" ? () => setPage("dashboard") : undefined}
          >
            <div key={page} className="animate-lark-tab h-full w-full">
              {page === "dashboard" && <DashboardPage />}
              {page === "apps" && <AppsPage />}
              {page === "servers" && <ServersPage />}
              {page === "rules" && <RulesPage />}
              {page === "connections" && <ConnectionsPage />}
              {page === "settings" && <SettingsPage />}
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
