import { Trash } from "@phosphor-icons/react";
import { Button } from "@/shared/ui/Button";
import { SearchInput } from "@/shared/ui/SearchInput";
import { SegmentedControl, type SegmentedOption } from "@/shared/ui/SegmentedControl";
import { ConnectionsTable } from "./connections/ConnectionsTable";
import { type NetworkFilter, useConnectionsManager } from "./connections/useConnectionsManager";

const NETWORK_FILTER_OPTIONS: ReadonlyArray<SegmentedOption<NetworkFilter>> = [
  { value: "all", label: "Все" },
  { value: "tcp", label: "TCP" },
  { value: "udp", label: "UDP" },
];

export function ConnectionsPage() {
  const manager = useConnectionsManager();

  return (
    <div className="mx-auto flex h-full w-full max-w-[960px] flex-col gap-3.5 px-5 py-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <h1 className="text-[15px] font-semibold tracking-tight text-[var(--text-primary)]">Соединения</h1>
          <span className="rounded-md bg-[var(--surface-hover)] px-1.5 py-0.5 font-mono text-[11px] tabular-nums text-[var(--text-secondary)]">
            {manager.filtered.length}
          </span>
        </div>

        <Button
          variant="danger"
          size="sm"
          disabled={manager.connections.length === 0}
          loading={manager.closingAll}
          onClick={() => void manager.handleCloseAll()}
        >
          <Trash weight="duotone" className="h-3.5 w-3.5" />
          Закрыть все
        </Button>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <SearchInput
          value={manager.query}
          onChange={manager.setQuery}
          placeholder="Приложение, домен, IP, правило…"
          className="min-w-[200px] flex-1"
          inputClassName="select-text"
        />

        <SegmentedControl
          options={NETWORK_FILTER_OPTIONS}
          value={manager.netFilter}
          onChange={manager.setNetFilter}
          className="bg-[var(--surface)]"
          buttonClassName="text-[11.5px]"
        />
      </div>

      <ConnectionsTable
        connections={manager.filtered}
        iconByAppId={manager.iconByAppId}
        onCloseOne={manager.handleCloseOne}
      />
    </div>
  );
}
