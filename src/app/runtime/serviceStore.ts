/**
 * Owns privileged Windows service status, install/uninstall actions, and component updates.
 * Deduplicates identical status polls and skips background polling while hidden or busy.
 */

import { isSameServiceStatus } from "@/shared/api/defaults";
import { larkApi } from "@/shared/api/tauri";
import type {
  ComponentProgressEvent,
  ComponentUpdateResult,
  ManagedComponentId,
  ServiceStatus,
} from "@/shared/api/types";
import { formatComponentUpdateResultMessage, formatError } from "@/shared/i18n";
import { ObservableStore, type StoreListener } from "./store";
import type { ToastTone } from "./toastStore";

export type ServiceActionKind = "install" | "uninstall" | null;

export interface ServiceSnapshot {
  serviceStatus: ServiceStatus | null;
  updatingComponent: ManagedComponentId | null;
  componentProgress: ComponentProgressEvent | null;
  serviceAction: ServiceActionKind;
}

export interface ServiceApi {
  getServiceStatus: () => Promise<ServiceStatus>;
  installService: () => Promise<ServiceStatus>;
  uninstallService: () => Promise<ServiceStatus>;
  updateMihomoComponent: () => Promise<ComponentUpdateResult>;
  updateProxifyreComponent: () => Promise<ComponentUpdateResult>;
  updateGeodbComponent: () => Promise<ComponentUpdateResult>;
}

export interface ServiceStoreDeps {
  notify: (msg: string, tone?: ToastTone) => void;
  refreshStatus: () => Promise<void>;
  refreshSettings: () => Promise<void>;
  api?: ServiceApi;
  pollIntervalMs?: number;
}

const DEFAULT_POLL_INTERVAL_MS = 15_000;

function isDocumentHidden(): boolean {
  return typeof document !== "undefined" && document.visibilityState === "hidden";
}

function invokeComponentUpdate(api: ServiceApi, component: ManagedComponentId): Promise<ComponentUpdateResult> {
  switch (component) {
    case "mihomo":
      return api.updateMihomoComponent();
    case "proxifyre":
      return api.updateProxifyreComponent();
    case "geodb":
      return api.updateGeodbComponent();
  }
}

export class ServiceStore {
  private readonly store = new ObservableStore<ServiceSnapshot>({
    serviceStatus: null,
    updatingComponent: null,
    componentProgress: null,
    serviceAction: null,
  });
  private readonly api: ServiceApi;
  private readonly notify: (msg: string, tone?: ToastTone) => void;
  private readonly refreshStatus: () => Promise<void>;
  private readonly refreshSettings: () => Promise<void>;
  private readonly pollIntervalMs: number;
  private pollTimer: ReturnType<typeof setInterval> | null = null;
  private disposed = false;

  constructor(deps: ServiceStoreDeps) {
    this.notify = deps.notify;
    this.refreshStatus = deps.refreshStatus;
    this.refreshSettings = deps.refreshSettings;
    this.api = deps.api ?? larkApi;
    this.pollIntervalMs = deps.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS;
  }

  readonly getSnapshot = (): ServiceSnapshot => this.store.getSnapshot();

  readonly subscribe = (listener: StoreListener): (() => void) => this.store.subscribe(listener);

  async hydrate(isActive: () => boolean = () => true): Promise<void> {
    const loaded = await this.api.getServiceStatus();
    if (this.disposed || !isActive()) return;
    this.commitServiceStatus(loaded ?? null);
  }

  readonly refresh = async (): Promise<void> => {
    const next = await this.api.getServiceStatus();
    if (this.disposed) return;
    this.commitServiceStatus(next ?? null);
  };

  readonly receiveProgress = (event: ComponentProgressEvent): void => {
    if (this.disposed) return;
    this.store.update((prev) => ({ ...prev, componentProgress: event }));
  };

  readonly runComponentUpdate = async (component: ManagedComponentId): Promise<boolean> => {
    const snap = this.store.getSnapshot();
    if (this.disposed || snap.updatingComponent !== null || snap.serviceAction !== null) {
      return false;
    }
    this.store.update((prev) => ({
      ...prev,
      updatingComponent: component,
      componentProgress: {
        component,
        stage: "checking",
        downloadedBytes: 0,
        totalBytes: null,
      },
    }));
    try {
      const res = await invokeComponentUpdate(this.api, component);
      if (!this.disposed) {
        this.notify(formatComponentUpdateResultMessage(res), "ok");
      }
      await Promise.allSettled([this.refresh(), this.refreshStatus(), this.refreshSettings()]);
      return true;
    } catch (err) {
      if (!this.disposed) {
        this.notify(formatError(err), "error");
      }
      return false;
    } finally {
      if (!this.disposed) {
        this.store.update((prev) => ({
          ...prev,
          updatingComponent: null,
          componentProgress: null,
        }));
      }
    }
  };

  readonly runServiceAction = async (action: "install" | "uninstall"): Promise<void> => {
    const snap = this.store.getSnapshot();
    if (this.disposed || snap.serviceAction !== null || snap.updatingComponent !== null) {
      return;
    }
    this.store.update((prev) => ({ ...prev, serviceAction: action }));
    try {
      const next = action === "install" ? await this.api.installService() : await this.api.uninstallService();
      if (!this.disposed) {
        this.commitServiceStatus(next ?? null);
        this.notify(
          action === "install" ? "Служба установлена" : "Служба удалена",
          action === "install" ? "ok" : "info",
        );
      }
    } catch (err) {
      if (!this.disposed) {
        this.notify(formatError(err), "error");
      }
    } finally {
      await Promise.allSettled([this.refresh(), this.refreshStatus()]);
      if (!this.disposed) {
        this.store.update((prev) => ({ ...prev, serviceAction: null }));
      }
    }
  };

  startPolling(isBusy: () => boolean): void {
    this.stopPolling();
    if (this.disposed) return;
    this.pollTimer = globalThis.setInterval(() => {
      if (this.disposed || isDocumentHidden() || isBusy()) {
        return;
      }
      void this.refresh().catch(() => {
        // Non-critical background sync.
      });
    }, this.pollIntervalMs);
  }

  dispose(): void {
    this.disposed = true;
    this.stopPolling();
  }

  private commitServiceStatus(next: ServiceStatus | null): void {
    this.store.update((prev) =>
      isSameServiceStatus(prev.serviceStatus, next) ? prev : { ...prev, serviceStatus: next },
    );
  }

  stopPolling(): void {
    if (this.pollTimer !== null) {
      globalThis.clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
  }
}
