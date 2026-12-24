import type { ReactNode } from "react";
import { cn } from "@/shared/lib/format";

interface EmptyStateProps {
  icon: ReactNode;
  title: string;
  action?: ReactNode;
  className?: string;
}

export function EmptyState({ icon, title, action, className }: EmptyStateProps) {
  return (
    <div
      className={cn(
        "flex flex-col items-center justify-center gap-3 rounded-xl border border-dashed border-[var(--border)] py-12 text-center",
        className
      )}
    >
      <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-[var(--surface-hover)] text-[var(--text-secondary)]">
        {icon}
      </div>
      <div className="text-[13px] font-medium text-[var(--text-secondary)]">
        {title}
      </div>
      {action}
    </div>
  );
}
