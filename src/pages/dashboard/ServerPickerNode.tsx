import { CaretDown, Check } from "@phosphor-icons/react";
import { useEffect, useRef, useState } from "react";
import type { PageId } from "@/app/runtime";
import type { Profile } from "@/shared/api/types";
import { cn, formatLatency, formatProfileProtocol, getLatencyTextClass } from "@/shared/lib/format";

function ServerPickerMenu({
  profiles,
  activeProfileId,
  disabled,
  onPick,
}: {
  profiles: Profile[];
  activeProfileId: string | null;
  disabled: boolean;
  onPick: (profileId: string, isSelected: boolean) => void;
}) {
  return (
    <div className="animate-lark-pop absolute right-0 left-0 z-30 mt-1.5 max-h-[240px] overflow-y-auto rounded-xl border border-[var(--border-strong)] bg-[var(--surface)] p-1 shadow-2xl">
      {profiles.map((prof) => {
        const isSelected = prof.id === activeProfileId;
        return (
          <button
            key={prof.id}
            type="button"
            disabled={disabled}
            onClick={() => onPick(prof.id, isSelected)}
            className={cn(
              "flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-2 text-left transition-colors cursor-pointer disabled:opacity-50 disabled:pointer-events-none",
              isSelected
                ? "bg-[var(--surface-hover)] text-[var(--text-primary)]"
                : "text-[var(--text-secondary)] hover:bg-[var(--surface-hover)]/70 hover:text-[var(--text-primary)]",
            )}
          >
            <div className="flex min-w-0 items-center gap-2">
              <Check
                weight="bold"
                className={cn("h-3.5 w-3.5 shrink-0", isSelected ? "text-[var(--accent)] opacity-100" : "opacity-0")}
              />
              <span className="truncate text-[12.5px] font-medium">{prof.name}</span>
            </div>
            <span className={cn("shrink-0 font-mono text-[11px] tabular-nums", getLatencyTextClass(prof.latencyMs))}>
              {formatLatency(prof.latencyMs)}
            </span>
          </button>
        );
      })}
    </div>
  );
}

interface ServerPickerNodeProps {
  profiles: Profile[];
  activeProfile: Profile | null;
  serverFlashing: boolean;
  pickerDisabled: boolean;
  onSelectProfile: (profileId: string) => void;
  onNavigate: (page: PageId) => void;
}

export function ServerPickerNode({
  profiles,
  activeProfile,
  serverFlashing,
  pickerDisabled,
  onSelectProfile,
  onNavigate,
}: ServerPickerNodeProps) {
  const [serverMenuOpen, setServerMenuOpen] = useState(false);
  const serverMenuRef = useRef<HTMLDivElement | null>(null);
  const isMenuVisible = serverMenuOpen && profiles.length > 0;

  useEffect(() => {
    if (!isMenuVisible) return;
    const onPointerDown = (e: MouseEvent) => {
      if (serverMenuRef.current && e.target instanceof Node && !serverMenuRef.current.contains(e.target)) {
        setServerMenuOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setServerMenuOpen(false);
    };
    window.addEventListener("mousedown", onPointerDown);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("mousedown", onPointerDown);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [isMenuVisible]);

  return (
    <div ref={serverMenuRef} className="relative min-w-0 flex-1">
      <button
        type="button"
        onClick={() => {
          if (profiles.length === 0) {
            onNavigate("servers");
            return;
          }
          setServerMenuOpen((prev) => !prev);
        }}
        className={cn(
          "w-full rounded-xl border border-[var(--border)] bg-[var(--surface)] px-4 py-3.5 text-left transition-colors hover:border-[var(--border-strong)] hover:bg-[var(--surface-hover)] cursor-pointer",
          serverFlashing && "lark-node-flash",
        )}
      >
        <div className="flex items-center justify-between text-[11px]">
          <span className="inline-flex items-center gap-1 text-[var(--text-muted)]">
            <span>{profiles.length > 0 ? "Сервер" : "Серверы"}</span>
            {profiles.length > 0 && (
              <CaretDown
                weight="bold"
                className={cn("h-3 w-3 transition-transform duration-150", isMenuVisible && "rotate-180")}
              />
            )}
          </span>

          {activeProfile && (
            <span className={cn("font-mono tabular-nums", getLatencyTextClass(activeProfile.latencyMs))}>
              {formatLatency(activeProfile.latencyMs)}
            </span>
          )}
        </div>

        <div className="mt-1 truncate text-[14.5px] font-medium tracking-tight text-[var(--text-primary)]">
          {activeProfile ? activeProfile.name : "Выбрать сервер"}
        </div>
        <div className="mt-0.5 truncate font-mono text-[11.5px] text-[var(--text-secondary)]">
          {activeProfile ? formatProfileProtocol(activeProfile) : "Импортировать профиль"}
        </div>
      </button>

      {isMenuVisible && (
        <ServerPickerMenu
          profiles={profiles}
          activeProfileId={activeProfile?.id ?? null}
          disabled={pickerDisabled}
          onPick={(profileId, isSelected) => {
            if (pickerDisabled) return;
            setServerMenuOpen(false);
            if (!isSelected) {
              onSelectProfile(profileId);
            }
          }}
        />
      )}
    </div>
  );
}
