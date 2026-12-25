/**
 * Bordered settings card container with hairline dividers between child rows.
 */

import type { ReactNode } from "react";
import { cn } from "@/shared/lib/format";

interface SettingsSectionProps {
  children: ReactNode;
  surface?: "default" | "subtle";
  className?: string;
}

export function SettingsSection({ children, surface = "default", className }: SettingsSectionProps) {
  return (
    <section
      className={cn(
        "divide-y divide-[var(--border)] rounded-xl border border-[var(--border)]",
        surface === "subtle" ? "bg-[var(--surface-subtle)]" : "bg-[var(--surface)]",
        className,
      )}
    >
      {children}
    </section>
  );
}
