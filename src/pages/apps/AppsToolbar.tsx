import { ArrowsClockwise, CircleNotch } from "@phosphor-icons/react";
import { AddAppMenu } from "@/features/pick-apps/AddAppMenu";
import { cn } from "@/shared/lib/format";
import { Button } from "@/shared/ui/Button";
import { SearchInput } from "@/shared/ui/SearchInput";
import { SegmentedControl, type SegmentedOption } from "@/shared/ui/SegmentedControl";
import { Tooltip } from "@/shared/ui/Tooltip";
import type { FilterMode } from "./process-scoring";

const FILTER_OPTIONS: ReadonlyArray<SegmentedOption<FilterMode>> = [
  { value: "all", label: "Все" },
  { value: "active", label: "Активные VPN" },
  { value: "running", label: "Запущенные" },
];

interface AppsToolbarProps {
  activeCount: number;
  totalCount: number;
  isApplying: boolean;
  refreshing: boolean;
  query: string;
  filter: FilterMode;
  onQueryChange: (value: string) => void;
  onFilterChange: (value: FilterMode) => void;
  onRefresh: () => void;
  onAppAdded: () => void;
  onError: (msg: string) => void;
}

export function AppsToolbar({
  activeCount,
  totalCount,
  isApplying,
  refreshing,
  query,
  filter,
  onQueryChange,
  onFilterChange,
  onRefresh,
  onAppAdded,
  onError,
}: AppsToolbarProps) {
  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <h1 className="text-[15px] font-semibold tracking-tight text-[var(--text-primary)]">Приложения</h1>
          <span className="rounded-md bg-[var(--surface-hover)] px-1.5 py-0.5 font-mono text-[11px] tabular-nums text-[var(--text-secondary)]">
            {activeCount} / {totalCount}
          </span>
          {isApplying && (
            <span className="animate-lark-fade inline-flex items-center gap-1 rounded-md border border-[var(--status-warn)]/25 bg-[var(--status-warn)]/10 px-2 py-0.5 text-[11px] font-medium text-[var(--status-warn)]">
              <CircleNotch weight="bold" className="h-3 w-3 animate-spin" />
              Применение…
            </span>
          )}
        </div>

        <div className="flex items-center gap-1.5">
          <Tooltip content="Обновить список процессов">
            <Button
              variant="ghost"
              size="icon"
              disabled={refreshing}
              onClick={onRefresh}
              aria-label="Обновить процессы"
            >
              <ArrowsClockwise weight="bold" className={cn("h-3.5 w-3.5", refreshing && "animate-spin")} />
            </Button>
          </Tooltip>
          <AddAppMenu onAdded={onAppAdded} onError={onError} />
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <SearchInput
          value={query}
          onChange={onQueryChange}
          placeholder="Поиск приложений…"
          className="min-w-[200px] flex-1"
          inputClassName="select-text"
        />

        <SegmentedControl
          options={FILTER_OPTIONS}
          value={filter}
          onChange={onFilterChange}
          className="bg-[var(--surface)]"
          buttonClassName="text-[11.5px]"
        />
      </div>
    </>
  );
}
