import type { ReactNode } from "react";
import { cn } from "@/shared/lib/format";

export type BadgeTone = "neutral" | "ok" | "warn" | "danger" | "accent";

interface BadgeProps {
  children: ReactNode;
  tone?: BadgeTone;
  mono?: boolean;
  className?: string;
}

const toneStyles: Record<BadgeTone, string> = {
  neutral:
    "border-[var(--border)] bg-[var(--surface-hover)] text-[var(--text-secondary)]",
  ok: "border-[var(--status-ok)]/25 bg-[var(--status-ok)]/10 text-[var(--status-ok)]",
  warn: "border-[var(--status-warn)]/30 bg-[var(--status-warn)]/10 text-[var(--status-warn)]",
  danger:
    "border-[var(--status-danger)]/30 bg-[var(--status-danger)]/10 text-[var(--status-danger)]",
  accent:
    "border-[var(--accent)]/30 bg-[var(--accent-soft)] text-[var(--accent)]",
};

export function Badge({
  children,
  tone = "neutral",
  mono = false,
  className,
}: BadgeProps) {
  return (
    <span
      className={cn(
        "inline-flex h-[20px] shrink-0 items-center gap-1 rounded-md border px-1.5 text-[10.5px] font-medium leading-none whitespace-nowrap",
        mono && "font-mono tracking-tight tabular-nums",
        toneStyles[tone],
        className
      )}
    >
      {children}
    </span>
  );
}
