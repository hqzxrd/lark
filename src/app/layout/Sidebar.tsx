import { useMemo } from "react";
import { useConfig, useUi, useVpn } from "@/app/runtime";
import type { ConnectionState } from "@/shared/api/types";
import { LarkMark } from "@/shared/ui/LarkMark";
import { SidebarFooter } from "./SidebarFooter";
import { SidebarNav } from "./SidebarNav";

export { getNavLabel } from "./nav-items";

function getBrandDotColor(state: ConnectionState): string {
  switch (state) {
    case "connected":
      return "var(--accent)";
    case "connecting":
    case "degraded":
      return "var(--status-warn)";
    case "error":
      return "var(--status-danger)";
    case "disconnected":
      return "var(--text-muted)";
  }
}

function SidebarBrandHeader({ state }: { state: ConnectionState }) {
  return (
    <div data-tauri-drag-region className="flex h-9 items-center px-5 select-none">
      <div className="pointer-events-none flex items-center gap-2">
        <LarkMark accentFeather className="h-[18px] w-[18px] text-[var(--text-primary)]" />
        <span className="font-mono text-[15px] font-medium tracking-[-0.03em] text-[var(--text-primary)]">
          lark
          <span className="transition-colors duration-200" style={{ color: getBrandDotColor(state) }}>
            .
          </span>
        </span>
      </div>
    </div>
  );
}

interface SidebarProps {
  healthOpen: boolean;
  setHealthOpen: (updater: boolean | ((prev: boolean) => boolean)) => void;
}

export function Sidebar({ healthOpen, setHealthOpen }: SidebarProps) {
  const { page, setPage } = useUi();
  const { status } = useVpn();
  const { settings, profiles, appRules, networkRules } = useConfig();

  const activeAppsCount = useMemo(() => appRules.filter((r) => r.enabled).length, [appRules]);

  const activeProfile = useMemo(() => {
    const primaryId = status.activeProfileId ?? settings.activeProfileId;
    if (!primaryId) return null;
    return profiles.find((p) => p.id === primaryId) ?? null;
  }, [profiles, settings.activeProfileId, status.activeProfileId]);

  return (
    <aside className="lark-dimmable relative z-20 flex w-[198px] shrink-0 flex-col justify-between border-r border-[var(--border)] bg-[var(--rail)] pb-3">
      <div>
        <SidebarBrandHeader state={status.state} />
        <SidebarNav
          page={page}
          activeAppsCount={activeAppsCount}
          profilesCount={profiles.length}
          rulesCount={networkRules.length}
          onSelectPage={setPage}
        />
      </div>

      <SidebarFooter healthOpen={healthOpen} setHealthOpen={setHealthOpen} activeProfile={activeProfile} />
    </aside>
  );
}
