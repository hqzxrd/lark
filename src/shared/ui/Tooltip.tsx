import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { createPortal } from "react-dom";
import { cn } from "@/shared/lib/format";

export type TooltipSide = "top" | "bottom" | "left" | "right";

interface TooltipProps {
  content: ReactNode;
  children: ReactNode;
  side?: TooltipSide;
  delayMs?: number;
  disabled?: boolean;
  className?: string;
}

interface Position {
  top: number;
  left: number;
}

const VIEWPORT_MARGIN = 8;
const TRIGGER_GAP = 7;

export function Tooltip({
  content,
  children,
  side = "top",
  delayMs = 150,
  disabled = false,
  className,
}: TooltipProps) {
  const triggerRef = useRef<HTMLSpanElement | null>(null);
  const tooltipRef = useRef<HTMLDivElement | null>(null);
  const timerRef = useRef<number | null>(null);
  const [open, setOpen] = useState(false);
  const [pos, setPos] = useState<Position | null>(null);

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
      if (!el || !el.isConnected) return;
      const rect = el.getBoundingClientRect();
      if (rect.width === 0 && rect.height === 0) return;
      setPos(null);
      setOpen(true);
    }, delayMs);
  }, [clearTimer, content, delayMs, disabled]);

  useEffect(() => {
    if (disabled || !content) {
      hide();
    }
  }, [content, disabled, hide]);

  useEffect(() => clearTimer, [clearTimer]);

  useEffect(() => {
    if (!open) return;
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
  }, [open, hide]);

  useLayoutEffect(() => {
    if (!open) return;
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

    const tipRect = tipEl.getBoundingClientRect();
    const vw = window.innerWidth;
    const vh = window.innerHeight;

    let placement: TooltipSide = side;
    if (
      placement === "top" &&
      rect.top < tipRect.height + TRIGGER_GAP + VIEWPORT_MARGIN
    ) {
      placement = "bottom";
    } else if (
      placement === "bottom" &&
      vh - rect.bottom < tipRect.height + TRIGGER_GAP + VIEWPORT_MARGIN
    ) {
      placement = "top";
    } else if (
      placement === "left" &&
      rect.left < tipRect.width + TRIGGER_GAP + VIEWPORT_MARGIN
    ) {
      placement = "right";
    } else if (
      placement === "right" &&
      vw - rect.right < tipRect.width + TRIGGER_GAP + VIEWPORT_MARGIN
    ) {
      placement = "left";
    }

    let top = 0;
    let left = 0;

    switch (placement) {
      case "top":
        top = rect.top - tipRect.height - TRIGGER_GAP;
        left = rect.left + (rect.width - tipRect.width) / 2;
        break;
      case "bottom":
        top = rect.bottom + TRIGGER_GAP;
        left = rect.left + (rect.width - tipRect.width) / 2;
        break;
      case "left":
        top = rect.top + (rect.height - tipRect.height) / 2;
        left = rect.left - tipRect.width - TRIGGER_GAP;
        break;
      case "right":
        top = rect.top + (rect.height - tipRect.height) / 2;
        left = rect.right + TRIGGER_GAP;
        break;
    }

    const maxLeft = Math.max(VIEWPORT_MARGIN, vw - tipRect.width - VIEWPORT_MARGIN);
    const maxTop = Math.max(VIEWPORT_MARGIN, vh - tipRect.height - VIEWPORT_MARGIN);
    left = Math.min(Math.max(left, VIEWPORT_MARGIN), maxLeft);
    top = Math.min(Math.max(top, VIEWPORT_MARGIN), maxTop);

    setPos((prev) =>
      prev && prev.top === top && prev.left === left ? prev : { top, left }
    );
  }, [open, side, content]);

  return (
    <>
      <span
        ref={triggerRef}
        onMouseEnter={show}
        onMouseLeave={hide}
        onPointerDown={hide}
        onFocus={(e) => {
          if (
            e.target instanceof HTMLElement &&
            e.target.matches(":focus-visible")
          ) {
            show();
          }
        }}
        onBlur={hide}
        className={cn(
          className?.includes("w-full") ? "flex max-w-full items-center" : "inline-flex max-w-full items-center",
          className
        )}
      >
        {children}
      </span>
      {open &&
        Boolean(content) &&
        typeof document !== "undefined" &&
        createPortal(
          <div
            ref={tooltipRef}
            role="tooltip"
            style={
              pos
                ? { top: pos.top, left: pos.left }
                : { top: 0, left: 0, visibility: "hidden" }
            }
            className="animate-lark-fade pointer-events-none fixed z-[60] max-w-[260px] rounded-lg border border-[var(--tooltip-border)] bg-[var(--tooltip-bg)] px-2.5 py-1.5 text-[11px] leading-snug text-[var(--tooltip-fg)] shadow-xl"
          >
            {content}
          </div>,
          document.body
        )}
    </>
  );
}
