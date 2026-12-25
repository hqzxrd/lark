/**
 * Manages active connections filtering, icon lookup, and single/bulk connection closing.
 */

import { useCallback, useDeferredValue, useEffect, useMemo, useRef, useState } from "react";
import { useConfig, useConnections, useUi, useVpn } from "@/app/runtime";
import { larkApi } from "@/shared/api/tauri";
import { formatError } from "@/shared/i18n";
import { useAsyncAction } from "@/shared/lib/useAsyncAction";

export type NetworkFilter = "all" | "tcp" | "udp";

export function useConnectionsManager() {
  const { notify } = useUi();
  const { refreshConnections } = useVpn();
  const { appRules } = useConfig();
  const connections = useConnections();
  const [query, setQuery] = useState("");
  const deferredQuery = useDeferredValue(query);
  const [netFilter, setNetFilter] = useState<NetworkFilter>("all");
  const { busy: closingAll, run: runCloseAll } = useAsyncAction();

  const closingIdsRef = useRef<Set<string>>(new Set());

  useEffect(() => {
    void refreshConnections().catch(() => {
      // Connections may be empty when core is stopped.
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
        Boolean(c.sniffHost?.toLowerCase().includes(q)) ||
        (c.host ?? "").toLowerCase().includes(q) ||
        (c.destinationIp ?? "").toLowerCase().includes(q) ||
        (c.rule ?? "").toLowerCase().includes(q)
      );
    });
    return matched.sort(
      (a, b) => (b.start ?? "").localeCompare(a.start ?? "") || (a.id ?? "").localeCompare(b.id ?? ""),
    );
  }, [connections, deferredQuery, netFilter]);

  const handleCloseOne = useCallback(
    (id: string) => {
      if (closingIdsRef.current.has(id)) return;
      closingIdsRef.current.add(id);
      void larkApi
        .closeConnection(id)
        .then(() =>
          refreshConnections().catch(() => {
            // Best-effort refresh after closing a single connection.
          }),
        )
        .catch((err) => {
          notify(formatError(err), "error");
        })
        .finally(() => {
          closingIdsRef.current.delete(id);
        });
    },
    [notify, refreshConnections],
  );

  const handleCloseAll = useCallback(async () => {
    if (connections.length === 0) return;
    await runCloseAll(async () => {
      try {
        await larkApi.closeAllConnections();
        await refreshConnections().catch(() => {
          // Best-effort refresh after closing all connections.
        });
      } catch (err) {
        notify(formatError(err), "error");
      }
    });
  }, [connections.length, notify, refreshConnections, runCloseAll]);

  return {
    connections,
    filtered,
    iconByAppId,
    query,
    setQuery,
    netFilter,
    setNetFilter,
    closingAll,
    handleCloseOne,
    handleCloseAll,
  };
}
