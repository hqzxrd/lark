import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { TAURI_EVENTS } from "./constants";
import { getMockBackend } from "./mock";
import { isTauriRuntime } from "./runtime";
import type {
  ComponentProgressEvent,
  ComponentUpdateStage,
  EnrichedConnection,
  ManagedComponentId,
  RuntimeStatus,
  TrafficSample,
} from "./types";

const MANAGED_COMPONENT_IDS = new Set<ManagedComponentId>(["mihomo", "proxifyre", "geodb"]);
const COMPONENT_UPDATE_STAGES = new Set<ComponentUpdateStage>([
  "checking",
  "downloading",
  "verifying",
  "installing",
  "reconnecting",
  "done",
]);

function parseComponentProgressEvent(raw: unknown): ComponentProgressEvent | null {
  if (!raw || typeof raw !== "object") return null;
  const record = raw as Record<string, unknown>;
  if (
    typeof record.component !== "string" ||
    !MANAGED_COMPONENT_IDS.has(record.component as ManagedComponentId) ||
    typeof record.stage !== "string" ||
    !COMPONENT_UPDATE_STAGES.has(record.stage as ComponentUpdateStage)
  ) {
    return null;
  }
  const downloadedBytes =
    typeof record.downloadedBytes === "number" && Number.isFinite(record.downloadedBytes) && record.downloadedBytes >= 0
      ? record.downloadedBytes
      : 0;
  const totalBytes =
    typeof record.totalBytes === "number" && Number.isFinite(record.totalBytes) && record.totalBytes >= 0
      ? record.totalBytes
      : null;
  return {
    component: record.component as ManagedComponentId,
    stage: record.stage as ComponentUpdateStage,
    downloadedBytes,
    totalBytes,
  };
}

interface SubscribeEventOptions {
  devMock?: () => UnlistenFn;
  noopOutsideTauri?: boolean;
}

async function subscribeEvent<T>(
  eventName: string,
  onPayload: (payload: T) => void,
  options?: SubscribeEventOptions,
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) {
    if (import.meta.env.DEV && options?.devMock) {
      return options.devMock();
    }
    if (options?.noopOutsideTauri) {
      return () => {};
    }
  }
  return listen<T>(eventName, (event) => onPayload(event.payload));
}

export function subscribeComponentProgress(handler: (event: ComponentProgressEvent) => void): Promise<UnlistenFn> {
  return subscribeEvent<unknown>(
    TAURI_EVENTS.componentProgress,
    (payload) => {
      const parsed = parseComponentProgressEvent(payload);
      if (parsed) {
        handler(parsed);
      }
    },
    { noopOutsideTauri: true },
  );
}

export function subscribeApplying(handler: (applying: boolean) => void): Promise<UnlistenFn> {
  return subscribeEvent<boolean>(TAURI_EVENTS.applying, (payload) => handler(Boolean(payload)), {
    noopOutsideTauri: true,
  });
}

export function subscribeLatencies(handler: (updates: Record<string, number | null>) => void): Promise<UnlistenFn> {
  return subscribeEvent<Record<string, number | null>>(
    TAURI_EVENTS.latencies,
    (payload) => {
      if (payload && typeof payload === "object") {
        handler(payload);
      }
    },
    { noopOutsideTauri: true },
  );
}

export function subscribeStatus(handler: (status: RuntimeStatus) => void): Promise<UnlistenFn> {
  return subscribeEvent<RuntimeStatus>(TAURI_EVENTS.status, handler, {
    devMock: () => getMockBackend().subscribeStatus(handler),
  });
}

export function subscribeTraffic(handler: (sample: TrafficSample) => void): Promise<UnlistenFn> {
  return subscribeEvent<TrafficSample>(TAURI_EVENTS.traffic, handler, {
    devMock: () => getMockBackend().subscribeTraffic(handler),
  });
}

export function subscribeConnections(handler: (connections: EnrichedConnection[]) => void): Promise<UnlistenFn> {
  return subscribeEvent<EnrichedConnection[]>(TAURI_EVENTS.connections, handler, {
    devMock: () => getMockBackend().subscribeConnections(handler),
  });
}
