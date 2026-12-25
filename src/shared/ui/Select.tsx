/**
 * Styled native `<select>` primitive aligned with Lark input sizing and theme tokens.
 */

import type { SelectHTMLAttributes } from "react";
import { cn } from "@/shared/lib/format";

type SelectSize = "sm" | "md";

interface SelectProps extends Omit<SelectHTMLAttributes<HTMLSelectElement>, "size"> {
  size?: SelectSize;
}

const SIZE_STYLES: Record<SelectSize, string> = {
  sm: "h-7.5 text-[12px]",
  md: "h-8 text-[12px] font-medium",
};

export function Select({ size = "sm", className, children, ...rest }: SelectProps) {
  return (
    <select
      {...rest}
      className={cn(
        "rounded-lg border border-[var(--border)] bg-[var(--surface-subtle)] px-2.5 text-[var(--text-primary)]",
        "focus:border-[var(--border-strong)] focus:outline-none cursor-pointer disabled:opacity-50",
        SIZE_STYLES[size],
        className,
      )}
    >
      {children}
    </select>
  );
}
