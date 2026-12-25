import { describe, expect, test } from "bun:test";
import { type StatusApi, StatusStore } from "@/app/runtime/statusStore";
import { DEFAULT_STATUS } from "@/shared/api/defaults";
import type { AppErrorPayload, RuntimeStatus } from "@/shared/api/types";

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

function makeStatus(overrides: Partial<RuntimeStatus> = {}): RuntimeStatus {
  return {
    ...DEFAULT_STATUS,
    ...overrides,
  };
}

function makeErrorPayload(detail = "Synthetic failure"): AppErrorPayload {
  return {
    category: "network",
    code: "INTERNAL",
    detail,
  };
}

function createHarness(apiOverrides: Partial<StatusApi> = {}) {
  const toasts: Array<{ message: string; tone?: string }> = [];
  const callbacks = {
    disconnected: 0,
    becameActive: 0,
    syncedProfileIds: [] as Array<string | null>,
  };

  const api: StatusApi = {
    getStatus: async () => makeStatus(),
    connectVpn: async () => makeStatus({ state: "connected", activeProfileId: "p-1" }),
    disconnectVpn: async () => makeStatus({ state: "disconnected", activeProfileId: "p-1" }),
    switchProfile: async (profileId) => makeStatus({ state: "connected", activeProfileId: profileId }),
    ...apiOverrides,
  };

  const store = new StatusStore({
    notify: (message, tone) => toasts.push({ message, tone }),
    api,
    callbacks: {
      onDisconnected: () => {
        callbacks.disconnected += 1;
      },
      onBecameActive: () => {
        callbacks.becameActive += 1;
      },
      onActiveProfileSynced: (profileId) => {
        callbacks.syncedProfileIds.push(profileId);
      },
    },
  });

  return { store, toasts, callbacks };
}

describe("StatusStore", () => {
  test("discards stale hydrate() response when live status arrived first", async () => {
    const hydrateDeferred = createDeferred<RuntimeStatus>();
    const { store } = createHarness({
      getStatus: () => hydrateDeferred.promise,
    });

    const hydratePromise = store.hydrate();
    store.receiveLiveStatus(
      makeStatus({
        state: "connected",
        activeProfileId: "live-profile",
        activeProfileName: "Live Demo",
      }),
    );

    hydrateDeferred.resolve(
      makeStatus({
        state: "disconnected",
        activeProfileId: "stale-profile",
      }),
    );
    await hydratePromise;

    expect(store.hasSeenLiveStatus()).toBe(true);
    expect(store.getStatus().state).toBe("connected");
    expect(store.getStatus().activeProfileId).toBe("live-profile");
  });

  test("discards hydrate() response when isActive returns false", async () => {
    const hydrateDeferred = createDeferred<RuntimeStatus>();
    let active = true;
    const { store } = createHarness({
      getStatus: () => hydrateDeferred.promise,
    });

    const hydratePromise = store.hydrate(() => active);
    active = false;
    hydrateDeferred.resolve(makeStatus({ state: "connected", activeProfileId: "late-profile" }));
    await hydratePromise;

    expect(store.getStatus().state).toBe("disconnected");
    expect(store.getStatus().activeProfileId).toBeNull();
  });

  test("discards older concurrent refresh() resolving after newer refresh()", async () => {
    const first = createDeferred<RuntimeStatus>();
    const second = createDeferred<RuntimeStatus>();
    let calls = 0;

    const { store } = createHarness({
      getStatus: () => {
        calls += 1;
        return calls === 1 ? first.promise : second.promise;
      },
    });

    const p1 = store.refresh();
    const p2 = store.refresh();

    second.resolve(makeStatus({ state: "connected", activeProfileId: "newer" }));
    await p2;
    expect(store.getStatus().activeProfileId).toBe("newer");

    first.resolve(makeStatus({ state: "disconnected", activeProfileId: "older" }));
    await p1;
    expect(store.getStatus().state).toBe("connected");
    expect(store.getStatus().activeProfileId).toBe("newer");
  });

  test("toggleVpn() guards concurrent clicks, emits actions, and commits returned status", async () => {
    const connectDeferred = createDeferred<RuntimeStatus>();
    const disconnectDeferred = createDeferred<RuntimeStatus>();
    let connectCalls = 0;
    let disconnectCalls = 0;

    const { store } = createHarness({
      connectVpn: () => {
        connectCalls += 1;
        return connectDeferred.promise;
      },
      disconnectVpn: () => {
        disconnectCalls += 1;
        return disconnectDeferred.promise;
      },
    });

    const firstConnect = store.toggleVpn();
    const duplicateConnect = store.toggleVpn();
    expect(store.getSnapshot().togglingVpn).toBe(true);
    expect(store.getSnapshot().vpnAction).toBe("connecting");
    expect(connectCalls).toBe(1);

    connectDeferred.resolve(makeStatus({ state: "connected", activeProfileId: "p-1" }));
    await Promise.all([firstConnect, duplicateConnect]);

    expect(store.getSnapshot().togglingVpn).toBe(false);
    expect(store.getSnapshot().vpnAction).toBeNull();
    expect(store.getStatus().state).toBe("connected");

    const firstDisconnect = store.toggleVpn();
    expect(store.getSnapshot().togglingVpn).toBe(true);
    expect(store.getSnapshot().vpnAction).toBe("disconnecting");
    expect(disconnectCalls).toBe(1);

    disconnectDeferred.resolve(makeStatus({ state: "disconnected", activeProfileId: "p-1" }));
    await firstDisconnect;

    expect(store.getSnapshot().togglingVpn).toBe(false);
    expect(store.getSnapshot().vpnAction).toBeNull();
    expect(store.getStatus().state).toBe("disconnected");
  });

  test("toggleVpn() notifies error toast and falls back to getStatus() when epoch is unchanged", async () => {
    const fallbackStatus = makeStatus({
      state: "error",
      lastError: makeErrorPayload("Connect timed out"),
    });
    let getStatusCalls = 0;

    const { store, toasts } = createHarness({
      connectVpn: async () => {
        throw makeErrorPayload("Port busy");
      },
      getStatus: async () => {
        getStatusCalls += 1;
        return fallbackStatus;
      },
    });

    await store.toggleVpn();

    expect(toasts).toHaveLength(1);
    expect(toasts[0]?.tone).toBe("error");
    expect(getStatusCalls).toBe(1);
    expect(store.getStatus().state).toBe("error");
    expect(store.getSnapshot().togglingVpn).toBe(false);
    expect(store.getSnapshot().vpnAction).toBeNull();
  });

  test("toggleVpn() discards fallback getStatus() if live status advances epoch", async () => {
    const fallbackDeferred = createDeferred<RuntimeStatus>();
    const { store, toasts } = createHarness({
      connectVpn: async () => {
        throw makeErrorPayload("Transient error");
      },
      getStatus: () => fallbackDeferred.promise,
    });

    const togglePromise = store.toggleVpn();
    await flushMicrotasks();

    store.receiveLiveStatus(makeStatus({ state: "connected", activeProfileId: "recovered" }));
    fallbackDeferred.resolve(makeStatus({ state: "error", activeProfileId: "stale-error" }));
    await togglePromise;

    expect(toasts).toHaveLength(1);
    expect(toasts[0]?.tone).toBe("error");
    expect(store.getStatus().state).toBe("connected");
    expect(store.getStatus().activeProfileId).toBe("recovered");
  });

  test("switchProfile() commits returned status, guards overlap, and notifies on failure", async () => {
    const switchDeferred = createDeferred<RuntimeStatus>();
    let switchCalls = 0;
    const { store, toasts } = createHarness({
      switchProfile: (id) => {
        switchCalls += 1;
        if (id === "p-fail") {
          return Promise.reject(makeErrorPayload("Profile broken"));
        }
        return switchDeferred.promise;
      },
      getStatus: async () => makeStatus({ state: "connected", activeProfileId: "p-safe" }),
    });

    const first = store.switchProfile("p-2");
    const duplicate = store.switchProfile("p-3");
    const blockedToggle = store.toggleVpn();
    expect(store.getSnapshot().switchingProfileId).toBe("p-2");
    expect(switchCalls).toBe(1);

    switchDeferred.resolve(makeStatus({ state: "connected", activeProfileId: "p-2" }));
    await Promise.all([first, duplicate, blockedToggle]);

    expect(store.getSnapshot().switchingProfileId).toBeNull();
    expect(store.getStatus().activeProfileId).toBe("p-2");

    await store.switchProfile("p-fail");
    expect(toasts).toHaveLength(1);
    expect(toasts[0]?.tone).toBe("error");
    expect(store.getStatus().activeProfileId).toBe("p-safe");
    expect(store.getSnapshot().switchingProfileId).toBeNull();
  });

  test("fires transition callbacks accurately across state changes", () => {
    const { store, callbacks } = createHarness();

    store.receiveLiveStatus(makeStatus({ state: "connecting", activeProfileId: "p-1" }));
    expect(callbacks.syncedProfileIds).toEqual(["p-1"]);
    expect(callbacks.becameActive).toBe(0);
    expect(callbacks.disconnected).toBe(0);

    store.receiveLiveStatus(makeStatus({ state: "connected", activeProfileId: "p-1" }));
    expect(callbacks.syncedProfileIds).toEqual(["p-1", "p-1"]);
    expect(callbacks.becameActive).toBe(1);
    expect(callbacks.disconnected).toBe(0);

    store.receiveLiveStatus(makeStatus({ state: "degraded", activeProfileId: "p-2" }));
    expect(callbacks.syncedProfileIds).toEqual(["p-1", "p-1", "p-2"]);
    expect(callbacks.becameActive).toBe(1);
    expect(callbacks.disconnected).toBe(0);

    store.receiveLiveStatus(makeStatus({ state: "error", activeProfileId: "p-2" }));
    expect(callbacks.syncedProfileIds).toEqual(["p-1", "p-1", "p-2", "p-2"]);
    expect(callbacks.becameActive).toBe(1);
    expect(callbacks.disconnected).toBe(1);

    store.receiveLiveStatus(makeStatus({ state: "disconnected", activeProfileId: null }));
    expect(callbacks.syncedProfileIds).toEqual(["p-1", "p-1", "p-2", "p-2", null]);
    expect(callbacks.becameActive).toBe(1);
    expect(callbacks.disconnected).toBe(2);
  });

  test("normalizes invalid ports and non-payload lastError values", () => {
    const { store } = createHarness();

    store.receiveLiveStatus(
      makeStatus({
        standardPort: 80,
        strictPort: 70_000,
        lastError: "invalid" as unknown as AppErrorPayload,
      }),
    );

    expect(store.getStatus().standardPort).toBe(DEFAULT_STATUS.standardPort);
    expect(store.getStatus().strictPort).toBe(DEFAULT_STATUS.strictPort);
    expect(store.getStatus().lastError).toBeNull();
  });
});
