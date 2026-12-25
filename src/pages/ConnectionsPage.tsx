import {
  useCallback,
  useDeferredValue,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { MagnifyingGlass, Pulse, Trash } from "@phosphor-icons/react";
import { useApp, useConnections } from "@/app/providers";
import { ConnectionRow } from "@/entities/connection/ConnectionRow";
import { larkApi } from "@/shared/api/tauri";
import { cn, formatError } from "@/shared/lib/format";
import { Button } from "@/shared/ui/Button";
import { EmptyState } from "@/shared/ui/EmptyState";

type NetworkFilter = "all" | "tcp" | "udp";

export function ConnectionsPage() {
  const { appRules, refreshConnections, notify } = useApp();
  const connections = useConnections();
  const [query, setQuery] = useState("");
  const deferredQuery = useDeferredValue(query);
  const [netFilter, setNetFilter] = useState<NetworkFilter>("all");
  const [closingAll, setClosingAll] = useState(false);
  const closingIdsRef = useRef<Set<string>>(new Set());

  useEffect(() => {
    void refreshConnections().catch(() => {
      // Connections may be empty when core is stopped
    });
  }, [refreshConnections]);

  const iconByAppId = useMemo(() => {
    const map = new Map<string, string>();
    for (const rule of appRules) {
      if (rule.id && rule.iconDataUrl) {
        map.set(rule.id, rule.iconDataUrl);
      }
    }
    return map;
  }, [appRules]);

  const filtered = useMemo(() => {
    const q = deferredQuery.trim().toLowerCase();
    const matched = connections.filter((c) => {
      if (netFilter !== "all" && (c.network ?? "").toLowerCase() !== netFilter) {
        return false;
      }
      if (!q) return true;
      return (
        (c.appName ?? "").toLowerCase().includes(q) ||
        (c.sourceProcess ?? "").toLowerCase().includes(q) ||
        Boolean(c.sniffHost && c.sniffHost.toLowerCase().includes(q)) ||
        (c.host ?? "").toLowerCase().includes(q) ||
        (c.destinationIp ?? "").toLowerCase().includes(q) ||
        (c.rule ?? "").toLowerCase().includes(q)
      );
    });
    return matched.sort(
      (a, b) =>
        (b.start ?? "").localeCompare(a.start ?? "") ||
        (a.id ?? "").localeCompare(b.id ?? "")
    );
  }, [connections, deferredQuery, netFilter]);

  const handleCloseOne = useCallback(
    (id: string) => {
      if (closingIdsRef.current.has(id)) return;
      closingIdsRef.current.add(id);
      void larkApi
        .closeConnection(id)
        .then(() => refreshConnections().catch(() => {}))
        .catch((err) => {
          notify(formatError(err), "error");
        })
        .finally(() => {
          closingIdsRef.current.delete(id);
        });
    },
    [notify, refreshConnections]
  );

  const handleCloseAll = async () => {
    if (closingAll || connections.length === 0) return;
    setClosingAll(true);
    try {
      await larkApi.closeAllConnections();
      await refreshConnections().catch(() => {});
    } catch (err) {
      notify(formatError(err), "error");
    } finally {
      setClosingAll(false);
    }
  };

  return (
    <div className="mx-auto flex h-full w-full max-w-[960px] flex-col gap-3.5 px-5 py-4">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <h1 className="text-[15px] font-semibold tracking-tight text-[var(--text-primary)]">
            Соединения
          </h1>
          <span className="rounded-md bg-[var(--surface-hover)] px-1.5 py-0.5 font-mono text-[11px] tabular-nums text-[var(--text-secondary)]">
            {filtered.length}
          </span>
        </div>

        <Button
          variant="danger"
          size="sm"
          disabled={connections.length === 0}
          loading={closingAll}
          onClick={() => void handleCloseAll()}
        >
          <Trash weight="duotone" className="h-3.5 w-3.5" />
          Закрыть все
        </Button>
      </div>

      {/* Search + Network Filter */}
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-[200px] flex-1">
          <MagnifyingGlass
            weight="bold"
            className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[var(--text-muted)]"
          />
          <input
            type="text"
            data-lark-search="true"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Приложение, домен, IP, правило…"
            className="h-8 w-full rounded-lg border border-[var(--border)] bg-[var(--surface)] pr-3 pl-8 text-[12.5px] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:border-[var(--border-strong)] focus:outline-none select-text"
          />
        </div>

        <div className="flex items-center rounded-lg border border-[var(--border)] bg-[var(--surface)] p-0.5">
          {(
            [
              { id: "all", label: "Все" },
              { id: "tcp", label: "TCP" },
              { id: "udp", label: "UDP" },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setNetFilter(tab.id)}
              className={cn(
                "rounded-md px-2.5 py-1 text-[11.5px] font-medium transition-colors cursor-pointer",
                netFilter === tab.id
                  ? "bg-[var(--surface-hover)] text-[var(--text-primary)]"
                  : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
              )}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {/* Live Connections Table */}
      <div className="min-h-0 flex-1 overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface)]">
        {filtered.length === 0 ? (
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
                {filtered.map((conn) => (
                  <ConnectionRow
                    key={conn.id}
                    connection={conn}
                    appIcon={
                      conn.appIcon ??
                      iconByAppId.get(conn.appId ?? "") ??
                      null
                    }
                    onClose={handleCloseOne}
                  />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
