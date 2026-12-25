import { cn } from "@/shared/lib/format";

interface SwitchProps {
  checked: boolean;
  onChange: (checked: boolean) => void;
  disabled?: boolean;
  size?: "sm" | "md";
  tone?: "ok" | "accent" | "danger";
  ariaLabel?: string;
  className?: string;
}

const ACTIVE_TONE: Record<"ok" | "accent" | "danger", string> = {
  ok: "bg-[var(--accent)] border-transparent",
  accent: "bg-[var(--accent)] border-transparent",
  danger: "bg-[var(--status-danger)] border-transparent",
};

function getThumbTranslate(checked: boolean, isSmall: boolean): string {
  if (!checked) return "translate-x-[1px]";
  return isSmall ? "translate-x-[15px]" : "translate-x-[17px]";
}

export function Switch({
  checked,
  onChange,
  disabled = false,
  size = "md",
  tone = "accent",
  ariaLabel,
  className,
}: SwitchProps) {
  const isSm = size === "sm";

  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={ariaLabel}
      disabled={disabled}
      onClick={(e) => {
        e.stopPropagation();
        if (!disabled) onChange(!checked);
      }}
      className={cn(
        "lark-switch-track relative inline-flex shrink-0 items-center rounded-full border cursor-pointer",
        "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--text-secondary)]",
        "disabled:opacity-40 disabled:pointer-events-none",
        isSm ? "h-[18px] w-[32px]" : "h-[20px] w-[36px]",
        checked ? ACTIVE_TONE[tone] : "bg-[var(--border-strong)] border-transparent",
        className,
      )}
    >
      <span
        className={cn(
          "lark-switch-thumb pointer-events-none block rounded-full bg-white shadow-[0_1px_2px_rgba(0,0,0,0.28)]",
          isSm ? "h-[14px] w-[14px]" : "h-[16px] w-[16px]",
          getThumbTranslate(checked, isSm),
        )}
      />
    </button>
  );
}
