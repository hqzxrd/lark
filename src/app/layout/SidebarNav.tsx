import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { type PageId, useConnectionsCount } from "@/app/runtime";
import { cn } from "@/shared/lib/format";
import { NAV_ITEMS } from "./nav-items";

function ConnectionsNavBadge() {
  const count = useConnectionsCount();
  if (count <= 0) return null;
  return <span className="font-mono text-[11px] tabular-nums text-[var(--text-muted)]">{count}</span>;
}

function NavItemBadge({
  id,
  activeAppsCount,
  profilesCount,
  rulesCount,
}: {
  id: PageId;
  activeAppsCount: number;
  profilesCount: number;
  rulesCount: number;
}) {
  if (id === "connections") {
    return <ConnectionsNavBadge />;
  }
  let count = 0;
  if (id === "apps") count = activeAppsCount;
  else if (id === "servers") count = profilesCount;
  else if (id === "rules") count = rulesCount;

  if (count <= 0) return null;
  return <span className="font-mono text-[11px] tabular-nums text-[var(--text-muted)]">{count}</span>;
}

export function SidebarNav({
  page,
  activeAppsCount,
  profilesCount,
  rulesCount,
  onSelectPage,
}: {
  page: PageId;
  activeAppsCount: number;
  profilesCount: number;
  rulesCount: number;
  onSelectPage: (page: PageId) => void;
}) {
  const [pillStyle, setPillStyle] = useState<{
    top: number;
    height: number;
  } | null>(null);
  const navRef = useRef<HTMLElement | null>(null);
  const navBtnRefs = useRef<Partial<Record<PageId, HTMLButtonElement | null>>>({});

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

  return (
    <nav ref={navRef} className="relative mt-3 space-y-0.5 px-3" aria-label="Навигация">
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

      {NAV_ITEMS.map((item) => {
        const Icon = item.icon;
        const active = page === item.id;
        return (
          <button
            key={item.id}
            ref={(el) => {
              navBtnRefs.current[item.id] = el;
            }}
            type="button"
            onClick={() => onSelectPage(item.id)}
            className={cn(
              "relative z-10 flex w-full items-center justify-between rounded-lg px-3 py-2 text-[12.5px] font-medium transition-colors duration-140 cursor-pointer",
              active ? "text-[var(--text-primary)]" : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]",
            )}
          >
            <span className="flex items-center gap-2.5">
              <Icon
                weight="duotone"
                className={cn(
                  "h-[15px] w-[15px] shrink-0 transition-colors",
                  active ? "text-[var(--text-primary)]" : "text-[var(--text-muted)]",
                )}
              />
              <span>{item.label}</span>
            </span>

            <NavItemBadge
              id={item.id}
              activeAppsCount={activeAppsCount}
              profilesCount={profilesCount}
              rulesCount={rulesCount}
            />
          </button>
        );
      })}
    </nav>
  );
}
