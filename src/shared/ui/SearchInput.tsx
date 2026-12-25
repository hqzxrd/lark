import { MagnifyingGlass } from "@phosphor-icons/react";
import { cn } from "@/shared/lib/format";

interface SearchInputProps {
  value: string;
  onChange: (value: string) => void;
  placeholder: string;
  className?: string;
  inputClassName?: string;
  ariaLabel?: string;
}

export function SearchInput({ value, onChange, placeholder, className, inputClassName, ariaLabel }: SearchInputProps) {
  return (
    <div className={cn("relative min-w-0", className)}>
      <MagnifyingGlass
        weight="bold"
        className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-tertiary)]"
      />
      <input
        type="text"
        value={value}
        data-lark-search="true"
        aria-label={ariaLabel}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        className={cn(
          "h-8 w-full rounded-lg border border-[var(--border)] bg-[var(--surface)] pr-3 pl-8 text-[12.5px] text-[var(--text-primary)] placeholder:text-[var(--text-tertiary)] focus:border-[var(--border-strong)] focus:outline-none",
          inputClassName,
        )}
      />
    </div>
  );
}
