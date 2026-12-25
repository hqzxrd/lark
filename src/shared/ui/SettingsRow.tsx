/**
 * Standard horizontal row for settings cards with optional tooltip, description, and wrapping.
 */

import type { ReactNode } from "react";
import { cn } from "@/shared/lib/format";
import { Tooltip } from "./Tooltip";

interface SettingsRowProps {
  label: ReactNode;
  tooltip?: ReactNode;
  tooltipClassName?: string;
  description?: ReactNode;
  wrap?: boolean;
  labelClassName?: string;
  className?: string;
  children: ReactNode;
}

export function SettingsRow({
  label,
  tooltip,
  tooltipClassName,
  description,
  wrap = false,
  labelClassName,
  className,
  children,
}: SettingsRowProps) {
  const labelNode =
    typeof label === "string" ? (
      <span className={cn("text-[12.5px] font-medium text-[var(--text-primary)]", labelClassName)}>{label}</span>
    ) : (
      label
    );

  const header = tooltip ? (
    <Tooltip className={tooltipClassName} content={tooltip}>
      {labelNode}
    </Tooltip>
  ) : (
    labelNode
  );

  return (
    <div className={cn("flex items-center justify-between gap-3 px-3.5 py-2.5", wrap && "flex-wrap", className)}>
      {description ? (
        <div className="min-w-0 space-y-0.5">
          {header}
          <div className="text-[11px] text-[var(--text-muted)]">{description}</div>
        </div>
      ) : (
        header
      )}
      {children}
    </div>
  );
}
