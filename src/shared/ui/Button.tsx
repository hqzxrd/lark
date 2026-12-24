import type { ButtonHTMLAttributes, ReactNode } from "react";
import { CircleNotch } from "@phosphor-icons/react";
import { cn } from "@/shared/lib/format";

export type ButtonVariant = "primary" | "secondary" | "ghost" | "danger";
export type ButtonSize = "xs" | "sm" | "md" | "icon";

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  loading?: boolean;
  children?: ReactNode;
}

const variantClasses: Record<ButtonVariant, string> = {
  primary:
    "bg-[var(--accent)] text-[var(--accent-fg)] border border-transparent hover:brightness-110 active:scale-[0.98]",
  secondary:
    "bg-[var(--surface)] text-[var(--text-primary)] border border-[var(--border)] hover:bg-[var(--surface-hover)] hover:border-[var(--border-strong)]",
  ghost:
    "bg-transparent text-[var(--text-secondary)] border border-transparent hover:bg-[var(--surface-hover)] hover:text-[var(--text-primary)]",
  danger:
    "bg-[var(--status-danger)]/10 text-[var(--status-danger)] border border-[var(--status-danger)]/25 hover:bg-[var(--status-danger)]/18",
};

const sizeClasses: Record<ButtonSize, string> = {
  xs: "h-6.5 px-2 text-[11px] gap-1 rounded-md",
  sm: "h-7.5 px-2.5 text-[12px] gap-1.5 rounded-lg",
  md: "h-8.5 px-3.5 text-[13px] gap-2 rounded-lg",
  icon: "h-7.5 w-7.5 p-0 rounded-lg justify-center",
};

export function Button({
  variant = "secondary",
  size = "sm",
  loading = false,
  disabled,
  className,
  children,
  type = "button",
  ...rest
}: ButtonProps) {
  return (
    <button
      type={type}
      disabled={disabled || loading}
      className={cn(
        "inline-flex items-center justify-center font-medium transition-all duration-140 cursor-pointer select-none whitespace-nowrap",
        "focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-[var(--text-secondary)]",
        "disabled:opacity-45 disabled:pointer-events-none",
        variantClasses[variant],
        sizeClasses[size],
        className
      )}
      {...rest}
    >
      {loading && (
        <CircleNotch weight="bold" className="h-3.5 w-3.5 animate-spin shrink-0" />
      )}
      {children}
    </button>
  );
}
