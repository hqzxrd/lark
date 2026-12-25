import { useEffect, useRef, useState } from "react";
import type { ConnectionState } from "@/shared/api/types";
import { cn } from "@/shared/lib/format";
import { LarkMark } from "@/shared/ui/LarkMark";
import { Tooltip } from "@/shared/ui/Tooltip";

export type VpnBusyAction = "connecting" | "disconnecting" | null;

interface PowerControlProps {
  state: ConnectionState;
  disabled?: boolean;
  busyAction?: VpnBusyAction;
  lastError?: string | null;
  onToggle: () => void;
}

const STATE_LABEL: Record<ConnectionState, string> = {
  disconnected: "Отключено",
  connecting: "Подключение…",
  connected: "Подключено",
  degraded: "Ограничено",
  error: "Ошибка",
};

export function PowerControl({
  state,
  disabled = false,
  busyAction = null,
  lastError,
  onToggle,
}: PowerControlProps) {
  const isDisconnecting = busyAction === "disconnecting";
  const isConnecting =
    !isDisconnecting && (busyAction === "connecting" || state === "connecting");
  const isConnected = !isDisconnecting && !isConnecting && state === "connected";
  const isDegraded = !isDisconnecting && !isConnecting && state === "degraded";
  const isError = !isDisconnecting && !isConnecting && state === "error";
  const isTransitioning = isConnecting || isDisconnecting;

  // Fire single ignition ripple only on genuine connect (not after a failed disconnect)
  const prevStateRef = useRef<ConnectionState>(
    isConnecting ? "connecting" : state
  );
  const prevBusyRef = useRef<VpnBusyAction>(busyAction);
  const [rippleKey, setRippleKey] = useState(0);

  useEffect(() => {
    const cameFromDisconnect = prevBusyRef.current === "disconnecting";
    const wasAlreadyConnected = prevStateRef.current === "connected";
    if (isConnected && !wasAlreadyConnected && !cameFromDisconnect) {
      setRippleKey((k) => k + 1);
    }
    prevStateRef.current = isConnecting ? "connecting" : state;
    prevBusyRef.current = busyAction;
  }, [isConnected, isConnecting, state, busyAction]);

  const label = isDisconnecting
    ? "Отключение…"
    : isConnecting
      ? "Подключение…"
      : (STATE_LABEL[state] ?? state);

  const button = (
    <button
      type="button"
      disabled={disabled || isTransitioning}
      onClick={onToggle}
      aria-label={isConnected || isDegraded ? "Отключить VPN" : "Подключить VPN"}
      className={cn(
        "group relative flex h-12 w-12 items-center justify-center rounded-xl border transition-all duration-200 cursor-pointer",
        "hover:-translate-y-[1px] active:scale-[0.94] disabled:cursor-default disabled:hover:translate-y-0",
        "focus-visible:outline-2 focus-visible:outline-offset-3 focus-visible:outline-[var(--accent)]",
        isConnected &&
          "border-transparent bg-[var(--accent)] text-[var(--accent-fg)] shadow-[0_8px_22px_-6px_var(--accent-glow)]",
        isDegraded &&
          "border-[var(--status-warn)]/50 bg-[var(--status-warn)]/12 text-[var(--status-warn)]",
        isError &&
          "border-[var(--status-danger)]/50 bg-[var(--status-danger)]/12 text-[var(--status-danger)]",
        isTransitioning &&
          "border-transparent bg-[var(--surface)] text-[var(--accent)]",
        !isConnected &&
          !isDegraded &&
          !isError &&
          !isTransitioning &&
          "border-[var(--border-strong)] bg-[var(--surface)] text-[var(--text-muted)] hover:border-[var(--text-muted)] hover:text-[var(--text-primary)]"
      )}
    >
      {/* Single ignition ripple on connect */}
      {rippleKey > 0 && isConnected && (
        <span
          key={rippleKey}
          aria-hidden="true"
          className="lark-ripple-fire pointer-events-none absolute inset-0 rounded-xl border-[1.5px] border-[var(--accent)]"
        />
      )}

      {/* Orbital perimeter trace while connecting / disconnecting (exact 50x50 centered on 48x48 button) */}
      {isTransitioning && (
        <svg
          aria-hidden="true"
          className="pointer-events-none absolute top-1/2 left-1/2 h-[50px] w-[50px] -translate-x-1/2 -translate-y-1/2"
          viewBox="0 0 50 50"
          fill="none"
        >
          <rect
            x="1"
            y="1"
            width="48"
            height="48"
            rx="12"
            pathLength={184}
            stroke={isDisconnecting ? "var(--status-warn)" : "var(--accent)"}
            strokeWidth="2"
            strokeLinecap="round"
            className="lark-orbit-rect"
          />
        </svg>
      )}

      <LarkMark lifted={isConnected} className="h-5 w-5" />
    </button>
  );

  return (
    <div className="relative flex shrink-0 items-center justify-center">
      <Tooltip content={lastError ?? null} disabled={!lastError} side="top">
        {button}
      </Tooltip>

      {/* Positioned absolutely below so button stays dead-center on the route flow axis */}
      <span
        className={cn(
          "pointer-events-none absolute top-full left-1/2 mt-2 -translate-x-1/2 whitespace-nowrap font-mono text-[10.5px] tracking-tight transition-colors",
          isDegraded && "text-[var(--status-warn)]",
          isError && "text-[var(--status-danger)]",
          isTransitioning && "text-[var(--text-secondary)]",
          !isDegraded &&
            !isError &&
            !isTransitioning &&
            "text-[var(--text-muted)]"
        )}
      >
        {label}
      </span>
    </div>
  );
}
