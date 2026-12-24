import { cn } from "@/shared/lib/format";

export type StatusDotTone = "ok" | "accent" | "warn" | "danger" | "idle" | "connecting";

interface StatusDotProps {
  tone: StatusDotTone;
  pulse?: boolean;
  size?: "xs" | "sm" | "md";
  className?: string;
}

const toneColors: Record<StatusDotTone, string> = {
  ok: "bg-[var(--status-ok)]",
  accent: "bg-[var(--accent)]",
  warn: "bg-[var(--status-warn)]",
  danger: "bg-[var(--status-danger)]",
  connecting: "bg-[var(--status-warn)]",
  idle: "bg-[var(--text-muted)]/60",
};

const sizeMap: Record<"xs" | "sm" | "md", string> = {
  xs: "h-1.5 w-1.5",
  sm: "h-2 w-2",
  md: "h-2.5 w-2.5",
};

export function StatusDot({
  tone,
  pulse = false,
  size = "sm",
  className,
}: StatusDotProps) {
  return (
    <span className={cn("relative inline-flex shrink-0", sizeMap[size], className)}>
      {(pulse || tone === "connecting") && (
        <span
          className={cn(
            "absolute inline-flex h-full w-full animate-ping rounded-full opacity-55",
            toneColors[tone]
          )}
        />
      )}
      <span
        className={cn(
          "relative inline-flex h-full w-full rounded-full transition-colors duration-200",
          toneColors[tone]
        )}
      />
    </span>
  );
}
