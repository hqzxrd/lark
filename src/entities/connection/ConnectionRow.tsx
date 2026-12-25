import { memo, useEffect, useState } from "react";
import { ArrowDown, ArrowUp, X } from "@phosphor-icons/react";
import type { EnrichedConnection } from "@/shared/api/types";
import { formatBytes, formatHostPort, getInitials } from "@/shared/lib/format";
import { Badge, type BadgeTone } from "@/shared/ui/Badge";
import { Tooltip } from "@/shared/ui/Tooltip";

interface ConnectionRowProps {
  connection: EnrichedConnection;
  appIcon?: string | null;
  onClose: (id: string) => void;
}

function resolveRoute(conn: EnrichedConnection): {
  label: string;
  tone: BadgeTone;
} {
  const chains = (conn.chains ?? []).map((c) => c.trim().toUpperCase());
  if (chains.some((c) => c === "REJECT" || c === "REJECT-DROP")) {
    return { label: "REJECT", tone: "danger" };
  }
  if (chains.includes("PROXY")) {
    return { label: "PROXY", tone: "accent" };
  }
  if (chains.includes("DIRECT") || chains.includes("DIRECT-PHYS")) {
    return { label: "DIRECT", tone: "neutral" };
  }
  if (chains.length > 0) {
    return { label: "PROXY", tone: "accent" };
  }
  return { label: conn.rule || "—", tone: "neutral" };
}

function areConnectionPropsEqual(
  prev: ConnectionRowProps,
  next: ConnectionRowProps
): boolean {
  if (prev.onClose !== next.onClose) return false;
  const prevIcon =
    prev.appIcon !== undefined ? prev.appIcon : prev.connection.appIcon;
  const nextIcon =
    next.appIcon !== undefined ? next.appIcon : next.connection.appIcon;
  if (prevIcon !== nextIcon) return false;
  const a = prev.connection;
  const b = next.connection;
  if (a === b) return true;
  if (
    a.id !== b.id ||
    a.upload !== b.upload ||
    a.download !== b.download ||
    a.host !== b.host ||
    a.sniffHost !== b.sniffHost ||
    a.destinationIp !== b.destinationIp ||
    a.destinationPort !== b.destinationPort ||
    a.network !== b.network ||
    a.rule !== b.rule ||
    a.appName !== b.appName ||
    a.sourceProcess !== b.sourceProcess ||
    a.inboundName !== b.inboundName
  ) {
    return false;
  }
  const ac = a.chains ?? [];
  const bc = b.chains ?? [];
  if (ac.length !== bc.length) return false;
  for (let i = 0; i < ac.length; i += 1) {
    if (ac[i] !== bc[i]) return false;
  }
  return true;
}

export const ConnectionRow = memo(function ConnectionRow({
  connection,
  appIcon,
  onClose,
}: ConnectionRowProps) {
  const resolvedIcon = appIcon !== undefined ? appIcon : connection.appIcon;
  const [iconFailed, setIconFailed] = useState(false);
  useEffect(() => {
    setIconFailed(false);
  }, [resolvedIcon]);

  const chains = connection.chains ?? [];
  const destHost =
    connection.sniffHost || connection.host || connection.destinationIp || "";
  const destDisplay = formatHostPort(destHost, connection.destinationPort);
  const route = resolveRoute(connection);
  const net = (connection.network || "—").toUpperCase();

  return (
    <tr className="group border-b border-[var(--border)]/70 transition-colors hover:bg-[var(--surface-hover)]/60">
      {/* App */}
      <td className="border-b border-[var(--border)]/70 py-2 pr-2 pl-3">
        <Tooltip
          className="w-full"
          content={
            <div className="space-y-0.5 font-mono text-[11px]">
              <div>{connection.sourceProcess || "—"}</div>
              <div className="opacity-70">inbound: {connection.inboundName || "—"}</div>
            </div>
          }
        >
          <div className="flex min-w-0 items-center gap-2">
            {resolvedIcon && !iconFailed ? (
              <img
                src={resolvedIcon}
                alt=""
                onError={() => setIconFailed(true)}
                className="h-5 w-5 shrink-0 rounded object-contain"
                draggable={false}
              />
            ) : (
              <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded border border-[var(--border)] bg-[var(--surface-subtle)] text-[9.5px] font-semibold text-[var(--text-secondary)]">
                {getInitials(connection.appName || connection.sourceProcess)}
              </span>
            )}
            <span className="truncate text-[12.5px] font-medium text-[var(--text-primary)]">
              {connection.appName || connection.sourceProcess || "—"}
            </span>
          </div>
        </Tooltip>
      </td>

      {/* Destination */}
      <td className="border-b border-[var(--border)]/70 py-2 px-2">
        <Tooltip
          className="w-full"
          content={
            <div className="space-y-0.5 font-mono text-[11px]">
              <div>
                IP: {formatHostPort(connection.destinationIp, connection.destinationPort)}
              </div>
              {connection.host && connection.host !== destHost && (
                <div className="opacity-70">Host: {connection.host}</div>
              )}
              {connection.sniffHost && (
                <div className="opacity-70">SNI: {connection.sniffHost}</div>
              )}
            </div>
          }
        >
          <span className="block truncate font-mono text-[12px] text-[var(--text-primary)]">
            {destDisplay}
          </span>
        </Tooltip>
      </td>

      {/* Network */}
      <td className="border-b border-[var(--border)]/70 py-2 px-2">
        <Badge tone={net === "UDP" ? "warn" : "neutral"} mono>
          {net}
        </Badge>
      </td>

      {/* Route / Rule */}
      <td className="border-b border-[var(--border)]/70 py-2 px-2">
        <Tooltip
          content={
            <div className="space-y-0.5 font-mono text-[11px]">
              <div>Rule: {connection.rule || "—"}</div>
              <div>Chain: {chains.join(" → ") || "—"}</div>
            </div>
          }
        >
          <Badge tone={route.tone} mono>
            {route.label}
          </Badge>
        </Tooltip>
      </td>

      {/* Up / Down */}
      <td className="border-b border-[var(--border)]/70 py-2 px-2 text-right font-mono text-[11px] tabular-nums text-[var(--text-secondary)] whitespace-nowrap">
        <span className="inline-flex items-center gap-0.5">
          <ArrowUp weight="bold" className="h-2.5 w-2.5 text-[var(--text-muted)]" />
          {formatBytes(connection.upload)}
        </span>
        <span className="mx-1 text-[var(--border-strong)]">/</span>
        <span className="inline-flex items-center gap-0.5">
          <ArrowDown weight="bold" className="h-2.5 w-2.5 text-[var(--text-muted)]" />
          {formatBytes(connection.download)}
        </span>
      </td>

      {/* Close */}
      <td className="border-b border-[var(--border)]/70 py-2 pr-2 pl-1 text-right">
        <Tooltip content="Закрыть соединение">
          <button
            type="button"
            onClick={() => onClose(connection.id)}
            aria-label="Закрыть соединение"
            className="inline-flex h-6 w-6 items-center justify-center rounded-md text-[var(--text-muted)] opacity-0 transition-all group-hover:opacity-100 focus-visible:opacity-100 hover:bg-[var(--status-danger)]/10 hover:text-[var(--status-danger)] cursor-pointer"
          >
            <X weight="bold" className="h-3.5 w-3.5" />
          </button>
        </Tooltip>
      </td>
    </tr>
  );
}, areConnectionPropsEqual);
