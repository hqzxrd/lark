import { cn } from "@/shared/lib/format";

export interface SegmentedOption<T extends string> {
  value: T;
  label: string;
  count?: number;
}

interface SegmentedControlProps<T extends string> {
  options: ReadonlyArray<SegmentedOption<T>>;
  value: T;
  onChange: (value: T) => void;
  role?: "tablist" | "group";
  ariaLabel?: string;
  className?: string;
  buttonClassName?: string;
}

export function SegmentedControl<T extends string>({
  options,
  value,
  onChange,
  role = "group",
  ariaLabel,
  className,
  buttonClassName,
}: SegmentedControlProps<T>) {
  const isTabList = role === "tablist";

  const containerClass = cn(
    "flex items-center gap-0.5 rounded-lg border border-[var(--border)] bg-[var(--surface-subtle)] p-0.5",
    className,
  );
  const getButtonClass = (active: boolean) =>
    cn(
      "inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-md px-2.5 py-1 text-[12px] font-medium transition-colors cursor-pointer",
      active
        ? "bg-[var(--surface)] text-[var(--text-primary)] shadow-sm"
        : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]",
      buttonClassName,
    );

  if (isTabList) {
    return (
      <div role="tablist" aria-label={ariaLabel} className={containerClass}>
        {options.map((opt) => {
          const active = value === opt.value;
          return (
            <button
              key={opt.value}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => onChange(opt.value)}
              className={getButtonClass(active)}
            >
              <span>{opt.label}</span>
              {opt.count !== undefined && (
                <span className="font-mono text-[10px] text-[var(--text-tertiary)] tabular-nums">{opt.count}</span>
              )}
            </button>
          );
        })}
      </div>
    );
  }

  return (
    // biome-ignore lint/a11y/useSemanticElements: segmented button group uses role="group" intentionally
    <div role="group" aria-label={ariaLabel} className={containerClass}>
      {options.map((opt) => {
        const active = value === opt.value;
        return (
          <button
            key={opt.value}
            type="button"
            aria-pressed={active}
            onClick={() => onChange(opt.value)}
            className={getButtonClass(active)}
          >
            <span>{opt.label}</span>
            {opt.count !== undefined && (
              <span className="font-mono text-[10px] text-[var(--text-tertiary)] tabular-nums">{opt.count}</span>
            )}
          </button>
        );
      })}
    </div>
  );
}
