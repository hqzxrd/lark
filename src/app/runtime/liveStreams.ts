/**
 * Isolated high-frequency stores for traffic and active connections.
 * Separate slices prevent 1Hz stream updates from re-rendering unrelated UI trees.
 */

import { DEFAULT_TRAFFIC } from "@/shared/api/defaults";
import { larkApi } from "@/shared/api/tauri";
import type { EnrichedConnection, RuntimeStatus, TrafficSample } from "@/shared/api/types";
import { isVpnActiveState } from "@/shared/lib/format";
import { ObservableStore, type StoreListener } from "./store";

export interface LiveStreamsApi {
  listConnections: () => Promise<EnrichedConnection[]>;
}

export interface LiveStreamsDeps {
  getStatus: () => RuntimeStatus;
  api?: LiveStreamsApi;
}

export interface ReadonlySlice<T> {
  readonly getSnapshot: () => T;
  readonly subscribe: (listener: StoreListener) => () => void;
}

function isDocumentHidden(): boolean {
  return typeof document !== "undefined" && document.visibilityState === "hidden";
}

function sanitizeTraffic(sample: TrafficSample | null | undefined): TrafficSample {
  if (!sample || typeof sample !== "object") return DEFAULT_TRAFFIC;
  return {
    upBytesPerSec: Number.isFinite(sample.upBytesPerSec) ? sample.upBytesPerSec : 0,
    downBytesPerSec: Number.isFinite(sample.downBytesPerSec) ? sample.downBytesPerSec : 0,
    totalUpload: Number.isFinite(sample.totalUpload) ? sample.totalUpload : 0,
    totalDownload: Number.isFinite(sample.totalDownload) ? sample.totalDownload : 0,
  };
}

export class LiveStreamsStore {
  private readonly trafficStore = new ObservableStore<TrafficSample>(DEFAULT_TRAFFIC);
  private readonly connectionsStore = new ObservableStore<EnrichedConnection[]>([]);
  private readonly connectionsCountStore = new ObservableStore<number>(0);

  readonly traffic: ReadonlySlice<TrafficSample> = {
    getSnapshot: this.trafficStore.getSnapshot,
    subscribe: this.trafficStore.subscribe,
  };
  readonly connections: ReadonlySlice<EnrichedConnection[]> = {
    getSnapshot: this.connectionsStore.getSnapshot,
    subscribe: this.connectionsStore.subscribe,
  };
  readonly connectionsCount: ReadonlySlice<number> = {
    getSnapshot: this.connectionsCountStore.getSnapshot,
    subscribe: this.connectionsCountStore.subscribe,
  };

  private readonly getStatus: () => RuntimeStatus;
  private readonly api: LiveStreamsApi;
  private connectionsSeq = 0;
  private liveConnectionsSeen = false;
  private pendingTraffic: TrafficSample | null = null;
  private pendingConnections: EnrichedConnection[] | null = null;
  private disposed = false;
  private listening = false;

  private readonly handleVisibilityActive = (): void => {
    if (this.disposed || isDocumentHidden()) return;
    if (this.pendingTraffic !== null) {
      const nextTraffic = this.pendingTraffic;
      this.pendingTraffic = null;
      this.trafficStore.set(nextTraffic);
    }
    if (this.pendingConnections !== null) {
      const nextConnections = this.pendingConnections;
      this.pendingConnections = null;
      this.commitConnections(nextConnections);
    }
    if (isVpnActiveState(this.getStatus().state)) {
      void this.refreshConnections().catch(() => {
        // Best-effort refresh when window returns to foreground.
      });
    }
  };

  private readonly handleVisibilityChange = (): void => {
    if (!isDocumentHidden()) {
      this.handleVisibilityActive();
    }
  };

  constructor(deps: LiveStreamsDeps) {
    this.getStatus = deps.getStatus;
    this.api = deps.api ?? larkApi;
  }

  startListening(): void {
    if (this.disposed || this.listening) return;
    if (typeof window !== "undefined" && typeof document !== "undefined") {
      window.addEventListener("focus", this.handleVisibilityActive);
      document.addEventListener("visibilitychange", this.handleVisibilityChange);
      this.listening = true;
    }
  }

  stopListening(): void {
    if (!this.listening) return;
    if (typeof window !== "undefined" && typeof document !== "undefined") {
      window.removeEventListener("focus", this.handleVisibilityActive);
      document.removeEventListener("visibilitychange", this.handleVisibilityChange);
    }
    this.listening = false;
  }

  readonly clearOnDisconnect = (): void => {
    this.connectionsSeq += 1;
    this.pendingTraffic = null;
    this.pendingConnections = null;
    this.trafficStore.set(DEFAULT_TRAFFIC);
    if (this.connectionsStore.getSnapshot().length > 0) {
      this.connectionsStore.set([]);
    }
    this.connectionsCountStore.set(0);
  };

  async hydrateConnections(isActive: () => boolean = () => true): Promise<void> {
    if (this.disposed || !isActive() || !isVpnActiveState(this.getStatus().state)) return;
    const seq = ++this.connectionsSeq;
    const raw = await this.api.listConnections();
    if (
      this.disposed ||
      !isActive() ||
      this.liveConnectionsSeen ||
      seq !== this.connectionsSeq ||
      !isVpnActiveState(this.getStatus().state)
    ) {
      return;
    }
    this.commitConnectionsVisible(Array.isArray(raw) ? raw : []);
  }

  readonly refreshConnections = async (): Promise<void> => {
    if (this.disposed || !isVpnActiveState(this.getStatus().state)) return;
    const seq = ++this.connectionsSeq;
    const raw = await this.api.listConnections();
    if (this.disposed || seq !== this.connectionsSeq || !isVpnActiveState(this.getStatus().state)) {
      return;
    }
    this.commitConnectionsVisible(Array.isArray(raw) ? raw : []);
  };

  readonly handleLiveTraffic = (sample: TrafficSample): void => {
    if (this.disposed || !isVpnActiveState(this.getStatus().state)) return;
    const next = sanitizeTraffic(sample);
    if (isDocumentHidden()) {
      this.pendingTraffic = next;
      return;
    }
    this.pendingTraffic = null;
    this.trafficStore.set(next);
  };

  readonly handleLiveConnections = (list: EnrichedConnection[]): void => {
    if (this.disposed || !isVpnActiveState(this.getStatus().state)) return;
    this.liveConnectionsSeen = true;
    this.connectionsSeq += 1;
    this.commitConnectionsVisible(Array.isArray(list) ? list : []);
  };

  dispose(): void {
    this.disposed = true;
    this.stopListening();
  }

  private commitConnectionsVisible(list: EnrichedConnection[]): void {
    if (isDocumentHidden()) {
      this.pendingConnections = list;
      return;
    }
    this.pendingConnections = null;
    this.commitConnections(list);
  }

  private commitConnections(list: EnrichedConnection[]): void {
    if (list.length === 0 && this.connectionsStore.getSnapshot().length === 0) {
      this.connectionsCountStore.set(0);
      return;
    }
    this.connectionsStore.set(list);
    this.connectionsCountStore.set(list.length);
  }
}
