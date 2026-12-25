import { describe, expect, spyOn, test } from "bun:test";
import { type ConfigApi, ConfigStore } from "@/app/runtime/configStore";
import { RestartHintsTracker } from "@/app/runtime/restartHints";
import { DEFAULT_SETTINGS, DEFAULT_STATUS } from "@/shared/api/defaults";
import type {
  AppErrorPayload,
  AppRule,
  AppSettings,
  Profile,
  RunningProcessInfo,
  RuntimeStatus,
} from "@/shared/api/types";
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

async function flushMicrotasks(turns = 4): Promise<void> {
  for (let i = 0; i < turns; i += 1) {
    await Promise.resolve();
  }
}

function makeErrorPayload(detail = "Synthetic failure"): AppErrorPayload {
  return {
    category: "config",
    code: "INTERNAL",
    detail,
  };
}

function makeRule(overrides: Partial<AppRule> = {}): AppRule {
  return {
    id: "demo-app",
    displayName: "Demo App",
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

function makeProfile(overrides: Partial<Profile> = {}): Profile {
  return {
    id: "profile-1",
    name: "Demo Node",
    protocol: "vless",
    server: "example.com",
    port: 443,
    supportsIpv6: false,
    sourceFormat: "uri",
    subscriptionUrl: null,
    latencyMs: 120,
    extraFields: {},
    updatedAt: "2026-01-01T00:00:00Z",
    ...overrides,
  };
}

function makeProcess(overrides: Partial<RunningProcessInfo> = {}): RunningProcessInfo {
  const executablePath = overrides.executablePath ?? "C:\\Apps\\Demo\\demo.exe";
  return {
    pid: 4242,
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

function createHarness(
  options: {
    status?: RuntimeStatus;
    api?: Partial<ConfigApi>;
    listRunningApps?: () => Promise<RunningProcessInfo[]>;
  } = {},
) {
  const status = options.status ?? { ...DEFAULT_STATUS, state: "connected" as const };
  const toasts: Array<{ message: string; tone?: string }> = [];
  let refreshStatusCalls = 0;

  let storeRef: ConfigStore | null = null;
  const restartHints = new RestartHintsTracker({
    getStatus: () => status,
    getAppRules: () => storeRef?.getAppRules() ?? [],
    api: {
      listRunningApps: options.listRunningApps ?? (async () => []),
    },
  });

  const api: ConfigApi = {
    getSettings: async () => DEFAULT_SETTINGS,
    updateSettings: async (next) => next,
    listProfiles: async () => [],
    listAppRules: async () => [],
    saveAppRule: async (rule) => rule,
    deleteAppRule: async () => {},
    listNetworkRules: async () => [],
    ...options.api,
  };

  const store = new ConfigStore({
    notify: (message, tone) => toasts.push({ message, tone }),
    getStatus: () => status,
    hasSeenLiveStatus: () => false,
    refreshStatus: async () => {
      refreshStatusCalls += 1;
    },
    restartHints,
    api,
  });
  storeRef = store;

  return {
    store,
    restartHints,
    toasts,
    getRefreshStatusCalls: () => refreshStatusCalls,
  };
}

describe("ConfigStore settings queue", () => {
  test("serializes rapid updateSettings patches so second patch sees first result", async () => {
    const first = createDeferred<AppSettings>();
    const second = createDeferred<AppSettings>();
    const received: AppSettings[] = [];

    const { store } = createHarness({
      api: {
        updateSettings: (next) => {
          received.push({ ...next });
          return received.length === 1 ? first.promise : second.promise;
        },
      },
    });

    const p1 = store.updateSettings({ ruDirect: false });
    const p2 = store.updateSettings({ blockQuic: false });
    await flushMicrotasks();

    expect(received).toHaveLength(1);
    expect(received[0]?.ruDirect).toBe(false);
    expect(received[0]?.blockQuic).toBe(true);

    first.resolve({ ...DEFAULT_SETTINGS, ruDirect: false, blockQuic: true });
    await p1;
    await flushMicrotasks();

    expect(received).toHaveLength(2);
    expect(received[1]?.ruDirect).toBe(false);
    expect(received[1]?.blockQuic).toBe(false);

    second.resolve({ ...DEFAULT_SETTINGS, ruDirect: false, blockQuic: false });
    await p2;

    expect(store.getSettings().ruDirect).toBe(false);
    expect(store.getSettings().blockQuic).toBe(false);
  });

  test("rolls back failed patch, notifies toast, and keeps queue working", async () => {
    let serverSettings: AppSettings = { ...DEFAULT_SETTINGS, ruDirect: true, blockQuic: true };
    let calls = 0;

    const { store, toasts } = createHarness({
      api: {
        getSettings: async () => serverSettings,
        updateSettings: async (next) => {
          calls += 1;
          if (calls === 1) {
            throw makeErrorPayload("Disk full");
          }
          serverSettings = next;
          return serverSettings;
        },
      },
    });

    const p1 = store.updateSettings({ ruDirect: false });
    const p2 = store.updateSettings({ blockQuic: false });
    await Promise.all([p1, p2]);

    expect(toasts).toHaveLength(1);
    expect(toasts[0]?.tone).toBe("error");
    expect(store.getSettings().ruDirect).toBe(true);
    expect(store.getSettings().blockQuic).toBe(false);
  });
});

describe("ConfigStore app rules optimistic mutations", () => {
  test("locks duplicate concurrent saveAppRuleOptimistic calls per key and commits saved rule", async () => {
    const saveDeferred = createDeferred<AppRule>();
    let saveCalls = 0;
    const rule = makeRule({ enabled: false });
    const busyKey = getRuleBusyKey(rule);

    const { store, restartHints } = createHarness({
      listRunningApps: async () => [makeProcess()],
      api: {
        listAppRules: async () => [rule],
        saveAppRule: () => {
          saveCalls += 1;
          return saveDeferred.promise;
        },
      },
    });

    await store.hydrateAppRules();
    const captureSpy = spyOn(restartHints, "captureBaselineForRule");

    const enabledRule: AppRule = { ...rule, enabled: true };
    const first = store.saveAppRuleOptimistic(busyKey, enabledRule);
    const duplicate = store.saveAppRuleOptimistic(busyKey, { ...enabledRule, killSwitch: true });

    expect(store.getSnapshot().busyAppKeys.has(busyKey)).toBe(true);
    expect(saveCalls).toBe(1);
    expect(await duplicate).toBe(false);
    expect(captureSpy).toHaveBeenCalledTimes(1);

    saveDeferred.resolve({ ...enabledRule, displayName: "Demo App Saved" });
    expect(await first).toBe(true);

    expect(store.getSnapshot().busyAppKeys.has(busyKey)).toBe(false);
    expect(store.getAppRules()[0]?.displayName).toBe("Demo App Saved");
    expect(store.getAppRules()[0]?.enabled).toBe(true);
    captureSpy.mockRestore();
  });

  test("rolls back failed save, notifies toast, removes restart hint, and refreshes status", async () => {
    const original = makeRule({ id: "demo-1", enabled: false });
    const other = makeRule({
      id: "other-1",
      displayName: "Other App",
      target: { kind: "exactPath", path: "C:\\Apps\\Other\\other.exe" },
    });
    const busyKey = getRuleBusyKey(original);

    const { store, restartHints, toasts, getRefreshStatusCalls } = createHarness({
      listRunningApps: async () => [makeProcess()],
      api: {
        listAppRules: async () => [original, other],
        saveAppRule: async () => {
          throw makeErrorPayload("Save denied");
        },
      },
    });

    await store.hydrateAppRules();
    const removeKeySpy = spyOn(restartHints, "removeKey");

    const ok = await store.saveAppRuleOptimistic(busyKey, { ...original, enabled: true });

    expect(ok).toBe(false);
    expect(toasts).toHaveLength(1);
    expect(toasts[0]?.tone).toBe("error");
    expect(getRefreshStatusCalls()).toBe(1);
    expect(removeKeySpy).toHaveBeenCalledWith(busyKey);
    expect(store.getAppRules().find((r) => r.id === "demo-1")?.enabled).toBe(false);
    expect(store.getAppRules().find((r) => r.id === "other-1")?.displayName).toBe("Other App");
    expect(store.getSnapshot().busyAppKeys.size).toBe(0);
    removeKeySpy.mockRestore();
  });

  test("preserves in-flight optimistic rules during refreshAppRules()", async () => {
    const saveADeferred = createDeferred<AppRule>();
    const saveCDeferred = createDeferred<AppRule>();
    const initialA = makeRule({ id: "app-a", enabled: false });
    const initialB = makeRule({
      id: "app-b",
      displayName: "App B",
      target: { kind: "exactPath", path: "C:\\Apps\\B\\b.exe" },
      enabled: false,
    });
    const busyKeyA = getRuleBusyKey(initialA);
    const createdC = makeRule({
      id: "app-c",
      displayName: "App C",
      target: { kind: "exactPath", path: "C:\\Apps\\C\\c.exe" },
      enabled: true,
    });
    const busyKeyC = getRuleBusyKey(createdC);

    const { store } = createHarness({
      api: {
        listAppRules: async () => [
          { ...initialA, enabled: false },
          { ...initialB, enabled: true },
        ],
        saveAppRule: (rule) => (rule.id === "app-a" ? saveADeferred.promise : saveCDeferred.promise),
      },
    });

    await store.hydrateAppRules();
    const saveA = store.saveAppRuleOptimistic(busyKeyA, { ...initialA, enabled: true });
    const saveC = store.saveAppRuleOptimistic(busyKeyC, createdC);
    await flushMicrotasks();

    await store.refreshAppRules();

    const byId = new Map(store.getAppRules().map((r) => [r.id, r]));
    expect(byId.get("app-a")?.enabled).toBe(true);
    expect(byId.get("app-b")?.enabled).toBe(true);
    expect(byId.get("app-c")?.enabled).toBe(true);

    saveADeferred.resolve({ ...initialA, enabled: true });
    saveCDeferred.resolve(createdC);
    await Promise.all([saveA, saveC]);
  });

  test("deleteAppRuleOptimistic removes hint key on success and rolls back on failure", async () => {
    const rule = makeRule({ id: "del-1", enabled: true });
    const busyKey = getRuleBusyKey(rule);
    let shouldFail = true;

    const { store, restartHints, toasts, getRefreshStatusCalls } = createHarness({
      api: {
        listAppRules: async () => [rule],
        deleteAppRule: async () => {
          if (shouldFail) throw makeErrorPayload("Delete failed");
        },
      },
    });

    await store.hydrateAppRules();
    const removeKeySpy = spyOn(restartHints, "removeKey");

    await store.deleteAppRuleOptimistic(busyKey, rule.id);
    expect(toasts).toHaveLength(1);
    expect(toasts[0]?.tone).toBe("error");
    expect(getRefreshStatusCalls()).toBe(1);
    expect(store.getAppRules()).toHaveLength(1);
    expect(removeKeySpy).toHaveBeenCalledWith(busyKey);

    shouldFail = false;
    await store.deleteAppRuleOptimistic(busyKey, rule.id);
    expect(store.getAppRules()).toHaveLength(0);
    expect(removeKeySpy).toHaveBeenCalledTimes(2);
    expect(store.getSnapshot().busyAppKeys.size).toBe(0);
    removeKeySpy.mockRestore();
  });
});

describe("ConfigStore live latencies", () => {
  test("updates latencies and preserves fresh live latency across concurrent refreshProfiles()", async () => {
    let nowMs = 1_000;
    const nowSpy = spyOn(Date, "now").mockImplementation(() => nowMs);
    const staleRefreshDeferred = createDeferred<Profile[]>();
    let callCount = 0;

    try {
      const { store } = createHarness({
        api: {
          listProfiles: () => {
            callCount += 1;
            if (callCount === 1) {
              return Promise.resolve([makeProfile({ id: "p-1", latencyMs: 150 })]);
            }
            if (callCount === 2) {
              return staleRefreshDeferred.promise;
            }
            return Promise.resolve([makeProfile({ id: "p-1", server: "node2.example.com", latencyMs: 250 })]);
          },
        },
      });

      await store.hydrateProfiles();

      nowMs = 1_100;
      const slowRefresh = store.refreshProfiles();

      // Live latency arrives after slowRefresh started.
      nowMs = 1_200;
      store.applyLiveLatencies({ "p-1": 42 });
      expect(store.getSnapshot().profiles[0]?.latencyMs).toBe(42);

      staleRefreshDeferred.resolve([makeProfile({ id: "p-1", latencyMs: 999 })]);
      await slowRefresh;
      expect(store.getSnapshot().profiles[0]?.latencyMs).toBe(42);

      // Invalid latency is sanitized to null.
      store.applyLiveLatencies({ "p-1": Number.NaN });
      expect(store.getSnapshot().profiles[0]?.latencyMs).toBeNull();

      // Changing endpoint identity resets preserved live latency to backend value.
      nowMs = 1_300;
      store.applyLiveLatencies({ "p-1": 55 });
      await store.refreshProfiles();
      expect(store.getSnapshot().profiles[0]?.server).toBe("node2.example.com");
      expect(store.getSnapshot().profiles[0]?.latencyMs).toBe(250);
    } finally {
      nowSpy.mockRestore();
    }
  });
});
