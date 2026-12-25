import { Pulse } from "@phosphor-icons/react";
import { ConnectionRow } from "@/entities/connection/ConnectionRow";
import type { EnrichedConnection } from "@/shared/api/types";
import { EmptyState } from "@/shared/ui/EmptyState";

interface ConnectionsTableProps {
  connections: EnrichedConnection[];
  iconByAppId: Map<string, string>;
  onCloseOne: (id: string) => void;
}

export function ConnectionsTable({ connections, iconByAppId, onCloseOne }: ConnectionsTableProps) {
  return (
    <div className="min-h-0 flex-1 overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface)]">
      {connections.length === 0 ? (
        <div className="flex h-full items-center justify-center p-6">
          <EmptyState
            icon={<Pulse weight="duotone" className="h-5 w-5" />}
            title="Нет активных соединений"
            className="w-full border-0"
          />
        </div>
      ) : (
        <div className="h-full overflow-auto">
          <table className="w-full table-fixed border-separate border-spacing-0 text-left">
            <thead className="sticky top-0 z-10 bg-[var(--surface-subtle)] text-[11px] font-medium uppercase tracking-wide text-[var(--text-muted)]">
              <tr>
                <th className="w-[24%] py-2 pr-2 pl-3 shadow-[inset_0_-1px_0_var(--border)]">Приложение</th>
                <th className="w-[34%] py-2 px-2 shadow-[inset_0_-1px_0_var(--border)]">Назначение</th>
                <th className="w-[10%] py-2 px-2 shadow-[inset_0_-1px_0_var(--border)]">Сеть</th>
                <th className="w-[12%] py-2 px-2 shadow-[inset_0_-1px_0_var(--border)]">Маршрут</th>
                <th className="w-[15%] py-2 px-2 text-right shadow-[inset_0_-1px_0_var(--border)]">Трафик</th>
                <th className="w-[5%] min-w-[34px] py-2 pr-2 pl-1 shadow-[inset_0_-1px_0_var(--border)]" />
              </tr>
            </thead>
            <tbody>
              {connections.map((conn) => (
                <ConnectionRow
                  key={conn.id}
                  connection={conn}
                  appIcon={conn.appIcon ?? iconByAppId.get(conn.appId ?? "") ?? null}
                  onClose={onCloseOne}
                />
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
