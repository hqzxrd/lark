import type { AppTarget, RuleAction, RuleMatchType } from "@/shared/api/types";

export function cn(
  ...values: Array<string | false | null | undefined>
): string {
  return values.filter(Boolean).join(" ");
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = bytes;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  const digits = idx === 0 ? 0 : value >= 100 ? 0 : value >= 10 ? 1 : 2;
  return `${value.toFixed(digits)} ${units[idx]}`;
}

export function formatSpeed(bytesPerSec: number): string {
  return `${formatBytes(bytesPerSec)}/s`;
}

export function formatLatency(ms: number | null): string {
  if (ms === null || !Number.isFinite(ms)) return "—";
  return `${Math.round(ms)} ms`;
}

export function getLatencyTone(
  ms: number | null
): "ok" | "warn" | "danger" | "neutral" {
  if (ms === null || !Number.isFinite(ms)) return "neutral";
  if (ms < 110) return "ok";
  if (ms < 250) return "warn";
  return "danger";
}

export function formatProtocol(
  protocol: string | null | undefined,
  extraFields?: Record<string, unknown> | null
): string {
  if (!protocol) return "—";
  const norm = protocol.trim().toLowerCase();
  if (
    (norm === "wireguard" || norm === "wg") &&
    Boolean(extraFields?.["amnezia-wg-option"])
  ) {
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
    | undefined
): string {
  if (!profile) return "—";
  return formatProtocol(profile.protocol, profile.extraFields);
}

export function formatHostPort(
  host: string | null | undefined,
  port: number | string | null | undefined
): string {
  const cleanHost = (host ?? "").trim();
  const cleanPort =
    port === null || port === undefined ? "" : String(port).trim();
  if (!cleanPort) return cleanHost || "—";
  if (!cleanHost) return `:${cleanPort}`;
  const isRawIpv6 =
    cleanHost.includes(":") &&
    !(cleanHost.startsWith("[") && cleanHost.endsWith("]"));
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
    case "msixPackageFamily": {
      const compat = target as unknown as {
        packageFamilyName?: string;
        package_family_name?: string;
      };
      return compat.packageFamilyName ?? compat.package_family_name ?? "";
    }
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

export function getAppTargetKey(
  target: AppTarget | null | undefined
): string {
  if (!target || typeof target !== "object") return "";
  const norm = (v: unknown) =>
    typeof v === "string"
      ? v.trim().toLowerCase().replace(/\//g, "\\").replace(/\\+$/, "")
      : "";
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
      const compat = target as unknown as {
        packageFamilyName?: string;
        package_family_name?: string;
      };
      const pfn = (compat.packageFamilyName ?? compat.package_family_name ?? "")
        .trim()
        .toLowerCase();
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

function humanizeErrorMessage(raw: string): string {
  const cleaned = raw
    .replace(
      /^(?:Storage error|Portable directory is not writable|Profile parse error|Config generation error|Mihomo core error|Interceptor error|Privileged service error|Firewall \/ Kill-Switch error|Process inspection error|Network error|Validation error|Not found|Module policy blocked connection|IO error):\s*/i,
      ""
    )
    .trim();

  if (!cleaned) return "Неизвестная ошибка";

  const lower = cleaned.toLowerCase();
  if (lower.includes("uac elevation prompt was cancelled")) {
    return "Запрос прав администратора (UAC) отменён.";
  }
  if (
    lower.includes("unauthorized_caller") ||
    lower.includes("not authorized to invoke")
  ) {
    return "Системная служба привязана к другой папке Lark. Нажмите «Переустановить службу» в «Настройках».";
  }
  if (
    lower.includes("named pipe unavailable") ||
    lower.includes("helper service is not running")
  ) {
    return "Системная служба Lark не запущена. Откройте «Настройки» и нажмите «Установить службу».";
  }
  if (lower.includes("access denied to lark privileged helper pipe")) {
    return "Нет доступа к системной службе Lark. Переустановите службу в «Настройках».";
  }
  if (
    lower.includes("mihomo") &&
    (lower.includes("not found") ||
      lower.includes("не найден") ||
      lower.includes("cannot find the file") ||
      lower.includes("os error 2"))
  ) {
    return "Не найден файл ядра mihomo.exe в папке bin/. Проверьте комплектность папки Lark.";
  }
  if (
    lower.includes("os error 10048") ||
    lower.includes("address already in use")
  ) {
    return "Локальный порт уже занят другой программой. Закройте конфликтующий клиент или смените порт в «Настройках».";
  }
  if (
    lower.includes("no supported profiles") ||
    lower.includes("no valid proxy") ||
    lower.includes("unsupported scheme") ||
    lower.includes("failed to parse")
  ) {
    return "Не удалось распознать конфигурацию сервера. Проверьте ссылку (VLESS, Hysteria2, Trojan, TUIC, SS, WireGuard/AWG) или YAML.";
  }
  if (lower.includes("connection refused")) {
    return "Соединение отклонено. Проверьте, запущен ли целевой сервис и верны ли параметры подключения.";
  }
  if (lower.includes("timed out") || lower.includes("timeout")) {
    return "Превышено время ожидания ответа. Проверьте сеть и повторите попытку.";
  }

  return cleaned;
}

export function formatError(err: unknown): string {
  if (typeof err === "string") {
    return humanizeErrorMessage(err);
  }
  if (err instanceof Error) {
    return humanizeErrorMessage(err.message || err.name);
  }
  if (err && typeof err === "object") {
    const maybe = err as {
      message?: unknown;
      code?: unknown;
      error?: unknown;
    };
    if (typeof maybe.message === "string" && maybe.message.trim()) {
      return humanizeErrorMessage(maybe.message);
    }
    if (typeof maybe.error === "string" && maybe.error.trim()) {
      return humanizeErrorMessage(maybe.error);
    }
    if (typeof maybe.code === "string" && maybe.code.trim()) {
      return humanizeErrorMessage(maybe.code);
    }
  }
  return "Неизвестная ошибка";
}
