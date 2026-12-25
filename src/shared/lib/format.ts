/**
 * Shared presentation formatters, target key canonicalization, and clipboard helpers.
 */

import type { AppTarget, ConnectionState, RuleAction, RuleMatchType } from "@/shared/api/types";

const BYTES_PER_KIB = 1024;
const LATENCY_GOOD_MAX_MS = 110;
const LATENCY_WARN_MAX_MS = 250;

export function cn(...values: Array<string | false | null | undefined>): string {
  return values.filter(Boolean).join(" ");
}

export function isVpnActiveState(state: ConnectionState | null | undefined): boolean {
  return state === "connected" || state === "degraded";
}

function getByteFractionDigits(unitIndex: number, value: number): number {
  if (unitIndex === 0) return 0;
  if (value >= 100) return 0;
  if (value >= 10) return 1;
  return 2;
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = bytes;
  let idx = 0;
  while (value >= BYTES_PER_KIB && idx < units.length - 1) {
    value /= BYTES_PER_KIB;
    idx += 1;
  }
  const digits = getByteFractionDigits(idx, value);
  return `${value.toFixed(digits)} ${units[idx]}`;
}

export function formatSpeed(bytesPerSec: number): string {
  return `${formatBytes(bytesPerSec)}/s`;
}

export function formatLatency(ms: number | null): string {
  if (ms === null || !Number.isFinite(ms)) return "—";
  return `${Math.round(ms)} ms`;
}

export function getLatencyTone(ms: number | null): "ok" | "warn" | "danger" | "neutral" {
  if (ms === null || !Number.isFinite(ms)) return "neutral";
  if (ms < LATENCY_GOOD_MAX_MS) return "ok";
  if (ms < LATENCY_WARN_MAX_MS) return "warn";
  return "danger";
}

export function getLatencyTextClass(ms: number | null): string {
  const tone = getLatencyTone(ms);
  if (tone === "ok") return "text-[var(--status-ok)]";
  if (tone === "warn") return "text-[var(--status-warn)]";
  if (tone === "danger") return "text-[var(--status-danger)]";
  return "text-[var(--text-tertiary)]";
}

export function formatProtocol(
  protocol: string | null | undefined,
  extraFields?: Record<string, unknown> | null,
): string {
  if (!protocol) return "—";
  const norm = protocol.trim().toLowerCase();
  if ((norm === "wireguard" || norm === "wg") && extraFields?.["amnezia-wg-option"]) {
    return "AWG";
  }
  const map: Record<string, string> = {
    amneziawg: "AWG",
    awg: "AWG",
    wireguard: "WG",
    wg: "WG",
    vless: "VLESS",
    vmess: "VMESS",
    hysteria2: "HY2",
    hy2: "HY2",
    tuic: "TUIC",
    trojan: "TROJAN",
    shadowsocks: "SS",
    ss: "SS",
    socks5: "SOCKS5",
    http: "HTTP",
  };
  return map[norm] ?? norm.toUpperCase();
}

export function formatProfileProtocol(
  profile:
    | {
        protocol?: string | null;
        extraFields?: Record<string, unknown> | null;
      }
    | null
    | undefined,
): string {
  if (!profile) return "—";
  return formatProtocol(profile.protocol, profile.extraFields);
}

export function formatHostPort(host: string | null | undefined, port: number | string | null | undefined): string {
  const cleanHost = (host ?? "").trim();
  const cleanPort = port === null || port === undefined ? "" : String(port).trim();
  if (!cleanPort) return cleanHost || "—";
  if (!cleanHost) return `:${cleanPort}`;
  const isRawIpv6 = cleanHost.includes(":") && !(cleanHost.startsWith("[") && cleanHost.endsWith("]"));
  return isRawIpv6 ? `[${cleanHost}]:${cleanPort}` : `${cleanHost}:${cleanPort}`;
}

export function formatTargetSummary(target: AppTarget): string {
  switch (target.kind) {
    case "exactPath":
      return target.path ?? "";
    case "pathPrefix":
      return `${target.prefix ?? ""}*`;
    case "wildcardPattern":
      return target.pattern ?? "";
    case "msixPackageFamily":
      return target.packageFamilyName ?? "";
  }
}

export function formatTargetKind(target: AppTarget): string {
  switch (target.kind) {
    case "exactPath":
      return "Файл";
    case "pathPrefix":
      return "Папка";
    case "wildcardPattern":
      return "Шаблон";
    case "msixPackageFamily":
      return "MSIX";
  }
}

export function formatRuleMatchType(matchType: RuleMatchType): string {
  switch (matchType) {
    case "domain":
      return "Домен";
    case "domainSuffix":
      return "Суффикс";
    case "domainKeyword":
      return "Ключ";
    case "ipCidr":
      return "IPv4";
    case "ipCidr6":
      return "IPv6";
  }
}

export function formatRuleAction(action: RuleAction): string {
  switch (action) {
    case "direct":
      return "Direct";
    case "proxy":
      return "Proxy";
    case "block":
      return "Block";
  }
}

export function getAppTargetKey(target: AppTarget | null | undefined): string {
  if (!target || typeof target !== "object") return "";
  const norm = (v: unknown) =>
    typeof v === "string" ? v.trim().toLowerCase().replace(/\//g, "\\").replace(/\\+$/, "") : "";
  switch (target.kind) {
    case "exactPath": {
      const p = norm(target.path);
      return p ? `exact:${p}` : "";
    }
    case "pathPrefix": {
      const p = norm(target.prefix);
      return p ? `prefix:${p}` : "";
    }
    case "wildcardPattern": {
      const p = norm(target.pattern);
      return p ? `wild:${p}` : "";
    }
    case "msixPackageFamily": {
      const pfn = (target.packageFamilyName ?? "").trim().toLowerCase();
      return pfn ? `msix:${pfn}` : "";
    }
    default:
      return "";
  }
}

export function getInitials(name: string): string {
  const cleaned = (name ?? "").replace(/\.exe$/i, "").trim();
  if (!cleaned) return "?";
  const words = cleaned.split(/[\s._-]+/).filter(Boolean);
  if (words.length >= 2) {
    const a = Array.from(words[0])[0] ?? "";
    const b = Array.from(words[1])[0] ?? "";
    return `${a}${b}`.toUpperCase();
  }
  return Array.from(cleaned).slice(0, 2).join("").toUpperCase();
}

export async function copyToClipboard(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    ta.remove();
    return ok;
  } catch {
    // Clipboard access may be blocked in restricted browser contexts.
    return false;
  }
}
