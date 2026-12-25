import { describe, expect, test } from "bun:test";
import { DEFAULT_STANDARD_PORT, DEFAULT_STRICT_PORT } from "@/shared/api/constants";
import { DEFAULT_SETTINGS, DEFAULT_STATUS, DEFAULT_TRAFFIC, isSameServiceStatus } from "@/shared/api/defaults";
import type { ServiceStatus } from "@/shared/api/types";

function makeServiceStatus(overrides: Partial<ServiceStatus> = {}): ServiceStatus {
  return {
    installed: true,
    running: true,
    pipeConnected: true,
    proxifyreInstalled: true,
    proxifyreRunning: true,
    proxifyreVersion: "1.0.0",
    proxifyreStartType: "manual",
    ndisrdRunning: true,
    wfpDynamicActive: false,
    activeNrptCount: 0,
    firewallProfileDisabled: false,
    ...overrides,
  };
}

describe("defaults", () => {
  test("DEFAULT_STATUS uses disconnected fail-safe defaults", () => {
    expect(DEFAULT_STATUS.state).toBe("disconnected");
    expect(DEFAULT_STATUS.activeProfileId).toBeNull();
    expect(DEFAULT_STATUS.standardPort).toBe(DEFAULT_STANDARD_PORT);
    expect(DEFAULT_STATUS.strictPort).toBe(DEFAULT_STRICT_PORT);
    expect(DEFAULT_STATUS.warnings).toEqual([]);
    expect(DEFAULT_STATUS.lastError).toBeNull();
    expect(DEFAULT_STATUS.mihomoRunning).toBe(false);
    expect(DEFAULT_STATUS.interceptorActive).toBe(false);
    expect(DEFAULT_STATUS.killSwitchActive).toBe(false);
  });

  test("DEFAULT_SETTINGS keeps protectedDns disabled by default", () => {
    expect(DEFAULT_SETTINGS.protectedDns).toBe(false);
    expect(DEFAULT_SETTINGS.standardPort).toBe(DEFAULT_STANDARD_PORT);
    expect(DEFAULT_SETTINGS.strictPort).toBe(DEFAULT_STRICT_PORT);
    expect(DEFAULT_SETTINGS.ipv6Policy).toBe("rejectWhenUnsupported");
    expect(DEFAULT_SETTINGS.theme).toBe("system");
  });

  test("DEFAULT_TRAFFIC initializes all counters to zero", () => {
    expect(DEFAULT_TRAFFIC).toEqual({
      upBytesPerSec: 0,
      downBytesPerSec: 0,
      totalUpload: 0,
      totalDownload: 0,
    });
  });
});

describe("isSameServiceStatus", () => {
  test("compares references, nullish values, and shallow fields", () => {
    const base = makeServiceStatus();
    expect(isSameServiceStatus(base, base)).toBe(true);
    expect(isSameServiceStatus(null, null)).toBe(true);
    expect(isSameServiceStatus(base, null)).toBe(false);
    expect(isSameServiceStatus(null, base)).toBe(false);
    expect(isSameServiceStatus(base, makeServiceStatus())).toBe(true);
    expect(isSameServiceStatus(base, makeServiceStatus({ activeNrptCount: 2 }))).toBe(false);
    expect(isSameServiceStatus(base, makeServiceStatus({ firewallProfileDisabled: true }))).toBe(false);
  });
});
