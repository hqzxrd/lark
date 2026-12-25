import { describe, expect, test } from "bun:test";
import { LiveStreamsStore } from "@/app/runtime/liveStreams";
import { DEFAULT_STATUS, DEFAULT_TRAFFIC } from "@/shared/api/defaults";
import type { EnrichedConnection, RuntimeStatus, TrafficSample } from "@/shared/api/types";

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

function makeConnection(id: string): EnrichedConnection {
  return {
    id,
    appId: null,
    appName: "Demo",
    appIcon: null,
    sourceProcess: "C:\\Apps\\Demo\\demo.exe",
    host: "example.com",
    sniffHost: null,
    destinationIp: "198.51.100.10",
    destinationPort: "443",
    network: "tcp",
    inboundName: "standard",
    rule: "Match",
    chains: ["Proxy"],
    upload: 100,
    download: 200,
    start: "2026-01-01T00:00:00Z",
  };
}

describe("LiveStreamsStore", () => {
  test("updates traffic and connections when active and ignores them when disconnected", () => {
    let status: RuntimeStatus = { ...DEFAULT_STATUS, state: "disconnected" };
    const store = new LiveStreamsStore({
      getStatus: () => status,
      api: { listConnections: async () => [] },
    });

    const sample: TrafficSample = {
      upBytesPerSec: 1024,
      downBytesPerSec: 4096,
      totalUpload: 10_000,
      totalDownload: 20_000,
    };

    store.handleLiveTraffic(sample);
    store.handleLiveConnections([makeConnection("c-1")]);
    expect(store.traffic.getSnapshot()).toEqual(DEFAULT_TRAFFIC);
    expect(store.connections.getSnapshot()).toHaveLength(0);
    expect(store.connectionsCount.getSnapshot()).toBe(0);

    status = { ...DEFAULT_STATUS, state: "connected" };
    store.handleLiveTraffic(sample);
    store.handleLiveConnections([makeConnection("c-1")]);
    expect(store.traffic.getSnapshot()).toEqual(sample);
    expect(store.connections.getSnapshot()).toHaveLength(1);
    expect(store.connectionsCount.getSnapshot()).toBe(1);

    status = { ...DEFAULT_STATUS, state: "degraded" };
    store.handleLiveConnections([makeConnection("c-1"), makeConnection("c-2")]);
    expect(store.connectionsCount.getSnapshot()).toBe(2);

    store.dispose();
  });

  test("sanitizes NaN and Infinity traffic fields to 0", () => {
    const store = new LiveStreamsStore({
      getStatus: () => ({ ...DEFAULT_STATUS, state: "connected" }),
      api: { listConnections: async () => [] },
    });

    store.handleLiveTraffic({
      upBytesPerSec: Number.NaN,
      downBytesPerSec: Number.POSITIVE_INFINITY,
      totalUpload: Number.NEGATIVE_INFINITY,
      totalDownload: 512,
    });

    expect(store.traffic.getSnapshot()).toEqual({
      upBytesPerSec: 0,
      downBytesPerSec: 0,
      totalUpload: 0,
      totalDownload: 512,
    });

    store.dispose();
  });

  test("connectionsCount notifies subscribers only when count actually changes", () => {
    const store = new LiveStreamsStore({
      getStatus: () => ({ ...DEFAULT_STATUS, state: "connected" }),
      api: { listConnections: async () => [] },
    });

    let connNotifications = 0;
    let countNotifications = 0;
    const unsubConn = store.connections.subscribe(() => {
      connNotifications += 1;
    });
    const unsubCount = store.connectionsCount.subscribe(() => {
      countNotifications += 1;
    });

    store.handleLiveConnections([makeConnection("c-1"), makeConnection("c-2")]);
    expect(connNotifications).toBe(1);
    expect(countNotifications).toBe(1);

    // Same length, new objects -> connections notifies, connectionsCount does NOT.
    store.handleLiveConnections([makeConnection("c-3"), makeConnection("c-4")]);
    expect(connNotifications).toBe(2);
    expect(countNotifications).toBe(1);

    // Different length -> both notify.
    store.handleLiveConnections([makeConnection("c-5")]);
    expect(connNotifications).toBe(3);
    expect(countNotifications).toBe(2);

    unsubConn();
    unsubCount();
    store.dispose();
  });

  test("clearOnDisconnect() resets slices and discards in-flight refreshConnections()", async () => {
    const pendingRefresh = createDeferred<EnrichedConnection[]>();
    let status: RuntimeStatus = { ...DEFAULT_STATUS, state: "connected" };
    const store = new LiveStreamsStore({
      getStatus: () => status,
      api: { listConnections: () => pendingRefresh.promise },
    });

    store.handleLiveTraffic({
      upBytesPerSec: 50,
      downBytesPerSec: 150,
      totalUpload: 500,
      totalDownload: 1500,
    });
    store.handleLiveConnections([makeConnection("c-active")]);

    const refreshPromise = store.refreshConnections();
    store.clearOnDisconnect();
    status = { ...DEFAULT_STATUS, state: "disconnected" };

    expect(store.traffic.getSnapshot()).toEqual(DEFAULT_TRAFFIC);
    expect(store.connections.getSnapshot()).toHaveLength(0);
    expect(store.connectionsCount.getSnapshot()).toBe(0);

    pendingRefresh.resolve([makeConnection("c-stale")]);
    await refreshPromise;

    expect(store.connections.getSnapshot()).toHaveLength(0);
    expect(store.connectionsCount.getSnapshot()).toBe(0);

    store.dispose();
  });

  test("discards stale hydrateConnections() when live connections arrive first", async () => {
    const hydrateDeferred = createDeferred<EnrichedConnection[]>();
    const store = new LiveStreamsStore({
      getStatus: () => ({ ...DEFAULT_STATUS, state: "connected" }),
      api: { listConnections: () => hydrateDeferred.promise },
    });

    const hydratePromise = store.hydrateConnections();
    store.handleLiveConnections([makeConnection("c-live")]);

    hydrateDeferred.resolve([makeConnection("c-stale-1"), makeConnection("c-stale-2")]);
    await hydratePromise;

    expect(store.connections.getSnapshot().map((c) => c.id)).toEqual(["c-live"]);
    expect(store.connectionsCount.getSnapshot()).toBe(1);

    store.dispose();
  });
});
