import { describe, expect, test } from "bun:test";
import type {
  AppErrorPayload,
  ComponentProgressEvent,
  ComponentUpdateStage,
  ManagedComponentId,
  Warning,
} from "@/shared/api/generated";
import {
  formatComponentProgressMessage,
  formatComponentTitle,
  formatComponentUpdateResultMessage,
  formatError,
  formatErrorPayload,
  formatGeodbInstalledLabel,
  formatWarning,
  getWarningSeverity,
  isAppErrorPayload,
} from "@/shared/i18n";

const ALL_WARNINGS: Warning[] = [
  { code: "PORTABLE_NOT_WRITABLE", detail: "Access denied" },
  { code: "GEODB_MISSING" },
  { code: "MIHOMO_OLD_VERSION", version: "1.19.10" },
  { code: "WINDOWS_SYSTEM_PROXY_ACTIVE", proxyServer: "127.0.0.1:7890" },
  { code: "WINDOWS_UDP_OFFLOAD_ENABLED" },
  { code: "KS_DNS_UNPROTECTED" },
  { code: "FIREWALL_PROFILE_DISABLED" },
  { code: "PROXIFYRE_NOT_INSTALLED" },
  { code: "NDISRD_NOT_RUNNING" },
  { code: "PROXIFYRE_OLD_VERSION", version: "2.7.0" },
  { code: "PROXIFYRE_AUTO_START" },
  { code: "SERVICE_NOT_INSTALLED" },
  { code: "SERVICE_STOPPED" },
  { code: "SERVICE_CALLER_MISMATCH" },
  { code: "PHYSICAL_ADAPTER_NOT_FOUND" },
  { code: "KILL_SWITCH_ENGAGE_FAILED", detail: "pipe closed" },
  { code: "INTERCEPTOR_DEGRADED" },
  { code: "PROTECTED_DNS_SERVICE_UNAVAILABLE" },
  {
    code: "PROTECTED_DNS_PORT_BUSY",
    protocol: "UDP",
    owner: { processName: "dnsfilter.exe", pid: 1234 },
  },
  { code: "PROTECTED_DNS_START_FAILED", detail: "bind failed" },
  { code: "PROTECTED_DNS_NRPT_FAILED", detail: "access denied" },
  { code: "PROTECTED_DNS_UPSTREAM_DOWN" },
  {
    code: "CONFIG_PARSE_ERROR",
    fileName: "settings.json",
    detail: "unexpected EOF",
    backupName: "settings.json.corrupt.bak",
  },
  { code: "KS_TARGET_UNRESOLVED", appName: "Demo", target: "C:\\Apps\\Demo.exe" },
  { code: "KS_TARGET_TRUNCATED", appName: "Demo", limit: 128, total: 240 },
  { code: "APP_TARGET_UNRESOLVED", appName: "Demo", target: "C:\\Apps\\Missing.exe" },
  {
    code: "MODULE",
    moduleCode: "CUSTOM_MOD_WARN",
    severity: "error",
    title: "Module title",
    detail: "Module detail",
  },
];

const ERROR_WARNING_CODES = new Set<string>([
  "PORTABLE_NOT_WRITABLE",
  "PROXIFYRE_NOT_INSTALLED",
  "NDISRD_NOT_RUNNING",
  "KILL_SWITCH_ENGAGE_FAILED",
  "PROTECTED_DNS_UPSTREAM_DOWN",
  "CUSTOM_MOD_WARN",
]);

const ALL_ERRORS: AppErrorPayload[] = [
  {
    code: "PORT_BUSY",
    protocol: "TCP",
    port: 10808,
    role: "standard",
    owner: { processName: "other.exe", pid: 4321 },
  },
  { code: "PORTS_MUST_DIFFER" },
  { code: "NO_ACTIVE_PROFILE" },
  { code: "PORTABLE_NOT_WRITABLE", path: "C:\\Program Files\\Lark" },
  { code: "INTERNAL_PORT_ALLOCATION_FAILED" },
  { code: "NDISRD_NOT_ACTIVE" },
  { code: "PROXIFYRE_NOT_ACTIVE" },
  { code: "MIHOMO_NOT_FOUND" },
  { code: "MIHOMO_BIND_FAILED", detail: "address in use" },
  { code: "MIHOMO_EXITED_EARLY", excerpt: "fatal config error" },
  { code: "MIHOMO_VERSION_TOO_OLD", version: "1.18.0" },
  { code: "WATCHDOG_MIHOMO_EXITED", killSwitchFailed: true },
  { code: "WATCHDOG_INTERCEPTOR_STOPPED", killSwitchFailed: true, detail: "pipe down" },
  { code: "SERVICE_NOT_INSTALLED" },
  { code: "UAC_CANCELLED" },
  { code: "SERVICE_UNAUTHORIZED_CALLER" },
  { code: "SERVICE_PIPE_UNAVAILABLE" },
  { code: "SERVICE_ACCESS_DENIED" },
  { code: "PROFILE_NOT_FOUND", profileId: "prof-1" },
  { code: "INVALID_PROFILE_ID", profileId: "../bad" },
  { code: "INVALID_PORT", port: 80 },
  { code: "INVALID_PORT_RANGE" },
  { code: "UDP_DIAGNOSTICS_REQUIRES_VPN" },
  { code: "INVALID_NETWORK_RULE", reason: "invalidIpv4Cidr", value: "999.0.0.1/32" },
  { code: "APP_FOLDER_INVALID" },
  { code: "APP_RULE_ID_INVALID" },
  { code: "APP_RULE_NOT_FOUND", appId: "app-1" },
  { code: "APP_PATH_EMPTY" },
  { code: "COMPONENT_ASSET_MISSING", component: "mihomo" },
  { code: "GITHUB_RATE_LIMIT" },
  { code: "UPDATER_CHECKSUM_MISSING", component: "proxifyre" },
  { code: "UPDATER_CHECKSUM_MISMATCH", component: "geodb" },
  { code: "INSTALLER_CANCELLED", uacRejected: true },
  { code: "INSTALLER_TIMED_OUT", stillRunning: true },
  { code: "INSTALLER_EXIT_CODE", exitCode: 1603 },
  { code: "MODULE_BLOCKED", detail: "Blocked by optional module" },
  { code: "TECHNICAL", category: "NETWORK", detail: "connection refused" },
];

describe("shared/i18n warnings", () => {
  test("covers all 27 warning variants with non-empty title/detail and accurate severity", () => {
    expect(ALL_WARNINGS).toHaveLength(27);
    const seen = new Set<string>();

    for (const warning of ALL_WARNINGS) {
      const formatted = formatWarning(warning);
      const severity = getWarningSeverity(warning);
      expect(formatted.title.trim().length).toBeGreaterThan(0);
      expect(formatted.detail.trim().length).toBeGreaterThan(0);
      expect(formatted.severity).toBe(severity);
      expect(severity).toBe(ERROR_WARNING_CODES.has(formatted.code) ? "error" : "warn");
      seen.add(warning.code);
    }

    expect(seen.size).toBe(27);
  });

  test("passes through MODULE warning fields verbatim", () => {
    const formatted = formatWarning({
      code: "MODULE",
      moduleCode: "MOD_TEST",
      severity: "warn",
      title: "Custom Title",
      detail: "Custom Detail",
    });
    expect(formatted).toEqual({
      code: "MOD_TEST",
      severity: "warn",
      title: "Custom Title",
      detail: "Custom Detail",
    });
  });

  test("formats optional fields in warnings cleanly", () => {
    expect(formatWarning({ code: "PORTABLE_NOT_WRITABLE", detail: null }).detail).toContain("C:\\Tools\\Lark");
    expect(formatWarning({ code: "PROTECTED_DNS_PORT_BUSY", protocol: "UDP", owner: null }).detail).toContain(
      "другой службой или программой",
    );
    expect(
      formatWarning({
        code: "CONFIG_PARSE_ERROR",
        fileName: "rules.json",
        detail: "bad json",
        backupName: null,
      }).detail,
    ).toBe("rules.json повреждён (bad json)");
  });
});

describe("shared/i18n errors", () => {
  test("covers all 37 AppErrorPayload variants and preserves E2E phrases", () => {
    expect(ALL_ERRORS).toHaveLength(37);
    const seen = new Set<string>();

    for (const err of ALL_ERRORS) {
      expect(isAppErrorPayload(err)).toBe(true);
      const msg = formatErrorPayload(err);
      expect(msg.trim().length).toBeGreaterThan(0);
      expect(formatError(err)).toBe(msg);
      seen.add(err.code);
    }

    expect(seen.size).toBe(37);
    expect(
      formatErrorPayload({
        code: "PORT_BUSY",
        protocol: "TCP",
        port: 10808,
        role: "standard",
        owner: null,
      }),
    ).toContain("уже занят");
    expect(formatErrorPayload({ code: "PORTS_MUST_DIFFER" })).toContain("должны различаться");
  });

  test("rejects non-payload objects in isAppErrorPayload", () => {
    expect(isAppErrorPayload(null)).toBe(false);
    expect(isAppErrorPayload("PORT_BUSY")).toBe(false);
    expect(isAppErrorPayload({ code: "UNKNOWN_CODE" })).toBe(false);
  });

  test("formats structured UAC and service error codes", () => {
    expect(formatError({ code: "UAC_CANCELLED" })).toBe("Запрос прав администратора (UAC) отменён.");
    expect(formatError({ code: "SERVICE_UNAUTHORIZED_CALLER" })).toBe(
      "Системная служба привязана к другой папке Lark. Нажмите «Переустановить службу» в «Настройках».",
    );
    expect(formatError({ code: "SERVICE_PIPE_UNAVAILABLE" })).toBe(
      "Системная служба Lark не запущена. Откройте «Настройки» и нажмите «Установить службу».",
    );
    expect(formatError({ code: "SERVICE_ACCESS_DENIED" })).toBe(
      "Нет доступа к системной службе Lark. Переустановите службу в «Настройках».",
    );
  });

  test("formats TECHNICAL category and detail without string sniffing", () => {
    expect(formatError({ code: "TECHNICAL", category: "NETWORK", detail: "connection refused" })).toBe(
      "Сетевая ошибка: connection refused",
    );
    expect(formatError({ code: "TECHNICAL", category: "IO", detail: "   " })).toBe("Ошибка ввода-вывода");
  });

  test("falls back to trimmed text for non-payload errors without sniffing or prefix stripping", () => {
    expect(formatError("  UAC elevation rejected by user  ")).toBe("UAC elevation rejected by user");
    expect(formatError("Storage error: disk quota exceeded")).toBe("Storage error: disk quota exceeded");
    expect(formatError("   ")).toBe("Неизвестная ошибка");
    expect(formatError(new Error("  connection refused  "))).toBe("connection refused");
    expect(formatError(new Error("   "))).toBe("Error");
    expect(formatError({ message: "boom", error: "other", code: "E1" })).toBe("boom");
    expect(formatError({ error: "fallback error", code: "E2" })).toBe("fallback error");
    expect(formatError({ code: "ERR_BAD" })).toBe("ERR_BAD");
    expect(formatError(null)).toBe("Неизвестная ошибка");
    expect(formatError(123)).toBe("Неизвестная ошибка");
  });
});

describe("shared/i18n updater", () => {
  test("formats component titles and geodb install states", () => {
    expect(formatComponentTitle("mihomo")).toBe("mihomo");
    expect(formatComponentTitle("proxifyre")).toBe("ProxiFyre");
    expect(formatComponentTitle("geodb")).toBe("Geo-базы");

    expect(formatGeodbInstalledLabel(null)).toBeNull();
    expect(formatGeodbInstalledLabel({ kind: "missing" })).toBeNull();
    expect(formatGeodbInstalledLabel({ kind: "partial" })).toBe("Частично");
    expect(formatGeodbInstalledLabel({ kind: "installed", totalBytes: 12.4 * 1024 * 1024 })).toBe(
      "Установлены (12.4 МБ)",
    );
  });

  test("formats all component progress stages and update results", () => {
    const components: ManagedComponentId[] = ["mihomo", "proxifyre", "geodb"];
    const stages: ComponentUpdateStage[] = [
      "checking",
      "downloading",
      "verifying",
      "installing",
      "reconnecting",
      "done",
    ];

    for (const component of components) {
      for (const stage of stages) {
        const event: ComponentProgressEvent = {
          component,
          stage,
          downloadedBytes: 0,
          totalBytes: null,
        };
        expect(formatComponentProgressMessage(event).trim().length).toBeGreaterThan(0);
      }

      expect(
        formatComponentUpdateResultMessage({
          component,
          version: "1.2.3",
          reconnected: true,
        }),
      ).toContain("1.2.3");
      expect(
        formatComponentUpdateResultMessage({
          component,
          version: "1.2.3",
          reconnected: false,
        }),
      ).toContain("1.2.3");
    }
  });
});
