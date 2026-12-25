import { describe, expect, test } from "bun:test";
import type { AppTarget } from "@/shared/api/types";
import {
  cn,
  formatBytes,
  formatHostPort,
  formatLatency,
  formatProfileProtocol,
  formatProtocol,
  formatRuleAction,
  formatRuleMatchType,
  formatSpeed,
  formatTargetKind,
  formatTargetSummary,
  getAppTargetKey,
  getInitials,
  getLatencyTextClass,
  getLatencyTone,
  isVpnActiveState,
} from "@/shared/lib/format";

describe("cn", () => {
  test("joins truthy class names and omits falsy values", () => {
    expect(cn("base", false, null, undefined, "", "active")).toBe("base active");
    expect(cn(false, null, undefined)).toBe("");
  });
});

describe("isVpnActiveState", () => {
  test("treats connected and degraded as active", () => {
    expect(isVpnActiveState("connected")).toBe(true);
    expect(isVpnActiveState("degraded")).toBe(true);
  });

  test("treats other states and nullish values as inactive", () => {
    expect(isVpnActiveState("disconnected")).toBe(false);
    expect(isVpnActiveState("connecting")).toBe(false);
    expect(isVpnActiveState("error")).toBe(false);
    expect(isVpnActiveState(null)).toBe(false);
    expect(isVpnActiveState(undefined)).toBe(false);
  });
});

describe("formatBytes and formatSpeed", () => {
  test("returns 0 B for zero, negative, and non-finite inputs", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(-512)).toBe("0 B");
    expect(formatBytes(Number.NaN)).toBe("0 B");
    expect(formatBytes(Number.POSITIVE_INFINITY)).toBe("0 B");
    expect(formatBytes(Number.NEGATIVE_INFINITY)).toBe("0 B");
  });

  test("formats binary units with magnitude-based precision", () => {
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(1024)).toBe("1.00 KB");
    expect(formatBytes(15 * 1024)).toBe("15.0 KB");
    expect(formatBytes(250 * 1024)).toBe("250 KB");
    expect(formatBytes(2.5 * 1024 ** 2)).toBe("2.50 MB");
    expect(formatBytes(3 * 1024 ** 3)).toBe("3.00 GB");
    expect(formatBytes(1024 ** 4)).toBe("1.00 TB");
    expect(formatBytes(2048 * 1024 ** 4)).toBe("2048 TB");
  });

  test("appends /s for speed formatting", () => {
    expect(formatSpeed(0)).toBe("0 B/s");
    expect(formatSpeed(2048)).toBe("2.00 KB/s");
  });
});

describe("latency helpers", () => {
  test("formats valid latencies rounded to whole ms and dash otherwise", () => {
    expect(formatLatency(null)).toBe("—");
    expect(formatLatency(Number.NaN)).toBe("—");
    expect(formatLatency(Number.POSITIVE_INFINITY)).toBe("—");
    expect(formatLatency(0)).toBe("0 ms");
    expect(formatLatency(42.6)).toBe("43 ms");
  });

  test("maps latency thresholds to tone and text class", () => {
    expect(getLatencyTone(null)).toBe("neutral");
    expect(getLatencyTone(Number.NaN)).toBe("neutral");
    expect(getLatencyTone(109)).toBe("ok");
    expect(getLatencyTone(110)).toBe("warn");
    expect(getLatencyTone(249)).toBe("warn");
    expect(getLatencyTone(250)).toBe("danger");

    expect(getLatencyTextClass(50)).toBe("text-[var(--status-ok)]");
    expect(getLatencyTextClass(150)).toBe("text-[var(--status-warn)]");
    expect(getLatencyTextClass(300)).toBe("text-[var(--status-danger)]");
    expect(getLatencyTextClass(null)).toBe("text-[var(--text-tertiary)]");
  });
});

describe("formatProtocol and formatProfileProtocol", () => {
  test("normalizes known aliases and upgrades wireguard with amnezia option", () => {
    expect(formatProtocol(null)).toBe("—");
    expect(formatProtocol("")).toBe("—");
    expect(formatProtocol("  wireguard ")).toBe("WG");
    expect(formatProtocol("wg", { "amnezia-wg-option": { jc: 4 } })).toBe("AWG");
    expect(formatProtocol("wireguard", { "amnezia-wg-option": null })).toBe("WG");
    expect(formatProtocol("hysteria2")).toBe("HY2");
    expect(formatProtocol("shadowsocks")).toBe("SS");
    expect(formatProtocol("vless")).toBe("VLESS");
    expect(formatProtocol("customproto")).toBe("CUSTOMPROTO");
  });

  test("handles nullish profile objects", () => {
    expect(formatProfileProtocol(null)).toBe("—");
    expect(formatProfileProtocol(undefined)).toBe("—");
    expect(
      formatProfileProtocol({
        protocol: "wireguard",
        extraFields: { "amnezia-wg-option": { jc: 3 } },
      }),
    ).toBe("AWG");
  });
});

describe("formatHostPort", () => {
  test("formats IPv4, domain, IPv6, and missing parts", () => {
    expect(formatHostPort("example.com", 443)).toBe("example.com:443");
    expect(formatHostPort("192.0.2.1", "8080")).toBe("192.0.2.1:8080");
    expect(formatHostPort("2001:db8::1", 443)).toBe("[2001:db8::1]:443");
    expect(formatHostPort("[2001:db8::1]", 443)).toBe("[2001:db8::1]:443");
    expect(formatHostPort("example.com", null)).toBe("example.com");
    expect(formatHostPort("", 443)).toBe(":443");
    expect(formatHostPort("  ", "")).toBe("—");
  });
});

describe("target and rule formatters", () => {
  const exact: AppTarget = { kind: "exactPath", path: "C:\\Apps\\Demo.exe" };
  const prefix: AppTarget = { kind: "pathPrefix", prefix: "C:\\Apps\\Demo\\" };
  const wild: AppTarget = {
    kind: "wildcardPattern",
    pattern: "C:\\Apps\\*\\demo.exe",
  };
  const msix: AppTarget = {
    kind: "msixPackageFamily",
    packageFamilyName: "Example.DemoApp_12345abcde",
    extraDataPrefixes: [],
  };

  test("formats target summary and kind", () => {
    expect(formatTargetSummary(exact)).toBe("C:\\Apps\\Demo.exe");
    expect(formatTargetSummary(prefix)).toBe("C:\\Apps\\Demo\\*");
    expect(formatTargetSummary(wild)).toBe("C:\\Apps\\*\\demo.exe");
    expect(formatTargetSummary(msix)).toBe("Example.DemoApp_12345abcde");

    expect(formatTargetKind(exact)).toBe("Файл");
    expect(formatTargetKind(prefix)).toBe("Папка");
    expect(formatTargetKind(wild)).toBe("Шаблон");
    expect(formatTargetKind(msix)).toBe("MSIX");
  });

  test("formats rule match types and actions", () => {
    expect(formatRuleMatchType("domain")).toBe("Домен");
    expect(formatRuleMatchType("domainSuffix")).toBe("Суффикс");
    expect(formatRuleMatchType("domainKeyword")).toBe("Ключ");
    expect(formatRuleMatchType("ipCidr")).toBe("IPv4");
    expect(formatRuleMatchType("ipCidr6")).toBe("IPv6");

    expect(formatRuleAction("direct")).toBe("Direct");
    expect(formatRuleAction("proxy")).toBe("Proxy");
    expect(formatRuleAction("block")).toBe("Block");
  });
});

describe("getAppTargetKey", () => {
  test("produces canonical lowercase backslash keys without trailing slashes", () => {
    expect(getAppTargetKey({ kind: "exactPath", path: "  C:/Apps/Foo/Bar.EXE  " })).toBe(
      "exact:c:\\apps\\foo\\bar.exe",
    );
    expect(getAppTargetKey({ kind: "pathPrefix", prefix: "C:/Apps/Foo///" })).toBe("prefix:c:\\apps\\foo");
    expect(
      getAppTargetKey({
        kind: "wildcardPattern",
        pattern: "C:/Apps/*/App.exe",
      }),
    ).toBe("wild:c:\\apps\\*\\app.exe");
    expect(
      getAppTargetKey({
        kind: "msixPackageFamily",
        packageFamilyName: "  Example.App_ABC123  ",
        extraDataPrefixes: [],
      }),
    ).toBe("msix:example.app_abc123");
  });

  test("returns empty string for nullish or empty targets", () => {
    expect(getAppTargetKey(null)).toBe("");
    expect(getAppTargetKey(undefined)).toBe("");
    expect(getAppTargetKey({ kind: "exactPath", path: "   " })).toBe("");
    expect(getAppTargetKey({ kind: "pathPrefix", prefix: "\\\\" })).toBe("");
    expect(
      getAppTargetKey({
        kind: "msixPackageFamily",
        packageFamilyName: "",
        extraDataPrefixes: [],
      }),
    ).toBe("");
  });
});

describe("getInitials", () => {
  test("extracts two uppercase initials and strips .exe suffix", () => {
    expect(getInitials("Browser.exe")).toBe("BR");
    expect(getInitials("my-sample-app.exe")).toBe("MS");
    expect(getInitials("chat_client")).toBe("CC");
    expect(getInitials("app.demo")).toBe("AD");
    expect(getInitials("   ")).toBe("?");
    expect(getInitials("A")).toBe("A");
  });
});
