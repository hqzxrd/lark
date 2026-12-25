/**
 * Portal-rendered hover/focus tooltip with delayed show and viewport-aware edge flipping.
 */

import { type ReactNode, useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { cn } from "@/shared/lib/format";
import { computeTooltipPosition, type TooltipPosition, type TooltipSide } from "./tooltip-position";

export type { TooltipSide } from "./tooltip-position";

const DEFAULT_TOOLTIP_DELAY_MS = 150;

interface TooltipProps {
  content: ReactNode;
  children: ReactNode;
  side?: TooltipSide;
  delayMs?: number;
  disabled?: boolean;
  className?: string;
}

export function Tooltip({
  content,
  children,
  side = "top",
  delayMs = DEFAULT_TOOLTIP_DELAY_MS,
  disabled = false,
  className,
}: TooltipProps) {
  const triggerRef = useRef<HTMLSpanElement | null>(null);
  const tooltipRef = useRef<HTMLDivElement | null>(null);
  const timerRef = useRef<number | null>(null);
  const [open, setOpen] = useState(false);
  const [pos, setPos] = useState<TooltipPosition | null>(null);

  const visible = open && !disabled && Boolean(content);

  const clearTimer = useCallback(() => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
  }, []);

  const hide = useCallback(() => {
    clearTimer();
    setOpen(false);
    setPos(null);
  }, [clearTimer]);

  const show = useCallback(() => {
    if (disabled || !content) return;
    clearTimer();
    timerRef.current = window.setTimeout(() => {
      timerRef.current = null;
      const el = triggerRef.current;
      if (!el?.isConnected) return;
      const rect = el.getBoundingClientRect();
      if (rect.width === 0 && rect.height === 0) return;
      setPos(null);
      setOpen(true);
    }, delayMs);
  }, [clearTimer, content, delayMs, disabled]);

  useEffect(() => clearTimer, [clearTimer]);

  useEffect(() => {
    if (!visible) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") hide();
    };
    window.addEventListener("scroll", hide, true);
    window.addEventListener("resize", hide);
    window.addEventListener("blur", hide);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("scroll", hide, true);
      window.removeEventListener("resize", hide);
      window.removeEventListener("blur", hide);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [visible, hide]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: re-measure tooltip position when content changes
  useLayoutEffect(() => {
    if (!visible) return;
    const triggerEl = triggerRef.current;
    const tipEl = tooltipRef.current;
    if (!triggerEl || !tipEl || !triggerEl.isConnected) {
      setOpen(false);
      return;
    }
    const rect = triggerEl.getBoundingClientRect();
    if (rect.width === 0 && rect.height === 0) {
      setOpen(false);
      return;
    }
    const next = computeTooltipPosition(
      rect,
      tipEl.getBoundingClientRect(),
      side,
      window.innerWidth,
      window.innerHeight,
    );
    setPos((prev) => (prev && prev.top === next.top && prev.left === next.left ? prev : next));
  }, [visible, side, content]);

  return (
    <>
      {/* biome-ignore lint/a11y/noStaticElementInteractions: tooltip hover/focus wrapper around arbitrary children */}
      <span
        ref={triggerRef}
        onMouseEnter={show}
        onMouseLeave={hide}
        onPointerDown={hide}
        onFocus={(e) => {
          if (e.target instanceof HTMLElement && e.target.matches(":focus-visible")) {
            show();
          }
        }}
        onBlur={hide}
        className={cn(
          className?.includes("w-full") ? "flex max-w-full items-center" : "inline-flex max-w-full items-center",
          className,
        )}
      >
        {children}
      </span>
      {visible &&
        typeof document !== "undefined" &&
        createPortal(
          <div
            ref={tooltipRef}
            role="tooltip"
            style={pos ? { top: pos.top, left: pos.left } : { top: 0, left: 0, visibility: "hidden" }}
            className="animate-lark-fade pointer-events-none fixed z-[60] max-w-[260px] rounded-lg border border-[var(--tooltip-border)] bg-[var(--tooltip-bg)] px-2.5 py-1.5 text-[11px] leading-snug text-[var(--tooltip-fg)] shadow-xl"
          >
            {content}
          </div>,
          document.body,
        )}
    </>
  );
}
