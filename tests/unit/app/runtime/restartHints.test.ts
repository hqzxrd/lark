import { describe, expect, test } from "bun:test";
import { RestartHintsTracker } from "@/app/runtime/restartHints";
import { DEFAULT_STATUS } from "@/shared/api/defaults";
import type { AppRule, RunningProcessInfo, RuntimeStatus } from "@/shared/api/types";
import { getRuleBusyKey } from "@/shared/lib/app-matching";

interface Deferred<T> {
  promise: Promise<T>;
  resolve: (value: T) => void;
  reject: (reason?: unknown) => void;
}

function createDeferred<T>(): Deferred<T> {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function makeRule(overrides: Partial<AppRule> = {}): AppRule {
  return {
    id: "demo",
    displayName: "Demo",
    target: { kind: "exactPath", path: "C:\\Apps\\Demo\\demo.exe" },
    enabled: true,
    killSwitch: false,
    killSwitchPersistent: false,
    tcpOnly: false,
    pinned: false,
    iconDataUrl: null,
    ...overrides,
  };
}

function makeProcess(overrides: Partial<RunningProcessInfo> = {}): RunningProcessInfo {
  const executablePath = overrides.executablePath ?? "C:\\Apps\\Demo\\demo.exe";
  return {
    pid: 1001,
    name: "demo.exe",
    displayName: "Demo",
    executablePath,
    suggestedTarget: { kind: "exactPath", path: executablePath },
    packageFamilyName: null,
    iconDataUrl: null,
    hasActiveSockets: true,
    isElevatedOrProtected: false,
    ...overrides,
  };
}

describe("RestartHintsTracker", () => {
  test("captures baselines for enabled active rules and ignores disabled or idle processes", async () => {
    const enabledRule = makeRule({
      id: "alpha",
      target: { kind: "exactPath", path: "C:\\Apps\\Alpha\\alpha.exe" },
      enabled: true,
    });
    const disabledRule = makeRule({
      id: "beta",
      target: { kind: "exactPath", path: "C:\\Apps\\Beta\\beta.exe" },
      enabled: false,
    });
    const idleRule = makeRule({
      id: "gamma",
      target: { kind: "exactPath", path: "C:\\Apps\\Gamma\\gamma.exe" },
      enabled: true,
    });
    const rules = [enabledRule, disabledRule, idleRule];
    const status: RuntimeStatus = { ...DEFAULT_STATUS, state: "connected" };

    const tracker = new RestartHintsTracker({
      getStatus: () => status,
      getAppRules: () => rules,
      api: {
        listRunningApps: async () => [
          makeProcess({ pid: 101, executablePath: "C:\\Apps\\Alpha\\alpha.exe" }),
          makeProcess({ pid: 102, executablePath: "C:\\Apps\\Beta\\beta.exe" }),
          makeProcess({
            pid: 103,
            executablePath: "C:\\Apps\\Gamma\\gamma.exe",
            hasActiveSockets: false,
          }),
        ],
      },
    });

    await tracker.captureBaselinesForEnabledRules();

    const hints = tracker.getSnapshot();
    expect(hints.has(getRuleBusyKey(enabledRule))).toBe(true);
    expect(hints.has(getRuleBusyKey(disabledRule))).toBe(false);
    expect(hints.has(getRuleBusyKey(idleRule))).toBe(false);
  });

  test("marks restart hint while baseline PID stays active and clears on restart or exit", async () => {
    const rule = makeRule();
    const key = getRuleBusyKey(rule);
    const status: RuntimeStatus = { ...DEFAULT_STATUS, state: "connected" };

    const tracker = new RestartHintsTracker({
      getStatus: () => status,
      getAppRules: () => [rule],
      api: {
        listRunningApps: async () => [makeProcess({ pid: 500 }), makeProcess({ pid: 501 })],
      },
    });

    await tracker.captureBaselineForRule(rule);
    expect(tracker.getSnapshot().has(key)).toBe(true);

    // One baseline PID exited, the other is still alive -> hint remains.
    tracker.reportRunningProcesses([makeProcess({ pid: 501 })]);
    expect(tracker.getSnapshot().has(key)).toBe(true);

    // Process restarted with a new PID -> hint clears.
    tracker.reportRunningProcesses([makeProcess({ pid: 900 })]);
    expect(tracker.getSnapshot().has(key)).toBe(false);

    // Re-capture and confirm exiting clears hint.
    await tracker.captureBaselineForRule(rule);
    expect(tracker.getSnapshot().has(key)).toBe(true);
    tracker.reportRunningProcesses([]);
    expect(tracker.getSnapshot().has(key)).toBe(false);
  });

  test("clear() wipes all hints and invalidates in-flight baseline fetches", async () => {
    const rule = makeRule();
    const key = getRuleBusyKey(rule);
    const singleProbe = createDeferred<RunningProcessInfo[]>();
    const bulkProbe = createDeferred<RunningProcessInfo[]>();
    let calls = 0;

    const tracker = new RestartHintsTracker({
      getStatus: () => ({ ...DEFAULT_STATUS, state: "connected" }),
      getAppRules: () => [rule],
      api: {
        listRunningApps: () => {
          calls += 1;
          return calls === 1 ? singleProbe.promise : bulkProbe.promise;
        },
      },
    });

    const pSingle = tracker.captureBaselineForRule(rule);
    const pBulk = tracker.captureBaselinesForEnabledRules();

    tracker.clear();
    expect(tracker.getSnapshot().size).toBe(0);

    singleProbe.resolve([makeProcess({ pid: 700 })]);
    bulkProbe.resolve([makeProcess({ pid: 701 })]);
    await Promise.all([pSingle, pBulk]);

    expect(tracker.getSnapshot().has(key)).toBe(false);
    expect(tracker.getSnapshot().size).toBe(0);
  });

  test("removeKey() removes only the targeted hint and invalidates its in-flight probe", async () => {
    const ruleA = makeRule({
      id: "a",
      target: { kind: "exactPath", path: "C:\\Apps\\A\\a.exe" },
    });
    const ruleB = makeRule({
      id: "b",
      target: { kind: "exactPath", path: "C:\\Apps\\B\\b.exe" },
    });
    const keyA = getRuleBusyKey(ruleA);
    const keyB = getRuleBusyKey(ruleB);
    const probeA = createDeferred<RunningProcessInfo[]>();
    let firstCall = true;

    const tracker = new RestartHintsTracker({
      getStatus: () => ({ ...DEFAULT_STATUS, state: "connected" }),
      getAppRules: () => [ruleA, ruleB],
      api: {
        listRunningApps: () => {
          if (firstCall) {
            firstCall = false;
            return Promise.resolve([
              makeProcess({ pid: 201, executablePath: "C:\\Apps\\A\\a.exe" }),
              makeProcess({ pid: 202, executablePath: "C:\\Apps\\B\\b.exe" }),
            ]);
          }
          return probeA.promise;
        },
      },
    });

    await tracker.captureBaselinesForEnabledRules();
    expect(tracker.getSnapshot().has(keyA)).toBe(true);
    expect(tracker.getSnapshot().has(keyB)).toBe(true);

    const pendingA = tracker.captureBaselineForRule(ruleA);
    tracker.removeKey(keyA);

    probeA.resolve([makeProcess({ pid: 299, executablePath: "C:\\Apps\\A\\a.exe" })]);
    await pendingA;

    expect(tracker.getSnapshot().has(keyA)).toBe(false);
    expect(tracker.getSnapshot().has(keyB)).toBe(true);
  });

  test("does nothing when VPN is disconnected", async () => {
    let calls = 0;
    const rule = makeRule();
    const tracker = new RestartHintsTracker({
      getStatus: () => ({ ...DEFAULT_STATUS, state: "disconnected" }),
      getAppRules: () => [rule],
      api: {
        listRunningApps: async () => {
          calls += 1;
          return [makeProcess({ pid: 300 })];
        },
      },
    });

    await tracker.captureBaselineForRule(rule);
    expect(calls).toBe(0);
    expect(tracker.getSnapshot().size).toBe(0);

    await tracker.captureBaselinesForEnabledRules();
    expect(calls).toBe(1);
    expect(tracker.getSnapshot().size).toBe(0);
  });
});
