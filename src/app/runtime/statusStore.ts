/**
 * Single owner of VPN runtime status, transition guards, and action flags.
 * Uses epoch/sequence guards so stale polls never overwrite newer live events or actions.
 */

import { MAX_PORT, MIN_USER_PORT } from "@/shared/api/constants";
import { DEFAULT_STATUS } from "@/shared/api/defaults";
import { larkApi } from "@/shared/api/tauri";
import type { ConnectionState, RuntimeStatus } from "@/shared/api/types";
import { formatError, isAppErrorPayload } from "@/shared/i18n";
import { isVpnActiveState } from "@/shared/lib/format";
import { ObservableStore, type StoreListener } from "./store";
import type { ToastTone } from "./toastStore";

export type VpnActionKind = "connecting" | "disconnecting" | null;

export interface StatusSnapshot {
  status: RuntimeStatus;
  togglingVpn: boolean;
  vpnAction: VpnActionKind;
  applyingChanges: boolean;
  switchingProfileId: string | null;
}

export interface StatusTransitionCallbacks {
  onDisconnected?: () => void;
  onBecameActive?: () => void;
  onActiveProfileSynced?: (profileId: string | null) => void;
}

export interface StatusApi {
  getStatus: () => Promise<RuntimeStatus>;
  connectVpn: () => Promise<RuntimeStatus>;
  disconnectVpn: () => Promise<RuntimeStatus>;
  switchProfile: (profileId: string) => Promise<RuntimeStatus>;
}

export interface StatusStoreDeps {
  notify: (msg: string, tone?: ToastTone) => void;
  api?: StatusApi;
  callbacks?: StatusTransitionCallbacks;
}

const CONNECTION_STATES = new Set<ConnectionState>(["disconnected", "connecting", "connected", "degraded", "error"]);

function sanitizePort(raw: unknown, fallback: number): number {
  if (typeof raw !== "number" || !Number.isInteger(raw)) return fallback;
  if (raw < MIN_USER_PORT || raw > MAX_PORT) return fallback;
  return raw;
}

function sanitizeConnectionState(raw: unknown): ConnectionState {
  if (typeof raw === "string" && CONNECTION_STATES.has(raw as ConnectionState)) {
    return raw as ConnectionState;
  }
  return "disconnected";
}

function normalizeStatus(raw: RuntimeStatus | null | undefined): RuntimeStatus {
  if (!raw || typeof raw !== "object") return DEFAULT_STATUS;
  return {
    ...DEFAULT_STATUS,
    ...raw,
    state: sanitizeConnectionState(raw.state),
    standardPort: sanitizePort(raw.standardPort, DEFAULT_STATUS.standardPort),
    strictPort: sanitizePort(raw.strictPort, DEFAULT_STATUS.strictPort),
    warnings: Array.isArray(raw.warnings) ? raw.warnings : [],
    lastError: isAppErrorPayload(raw.lastError) ? raw.lastError : null,
  };
}

export class StatusStore {
  private readonly store = new ObservableStore<StatusSnapshot>({
    status: DEFAULT_STATUS,
    togglingVpn: false,
    vpnAction: null,
    applyingChanges: false,
    switchingProfileId: null,
  });
  private readonly api: StatusApi;
  private readonly notify: (msg: string, tone?: ToastTone) => void;
  private callbacks: StatusTransitionCallbacks;
  private statusEpoch = 0;
  private refreshSeq = 0;
  private committedRefreshSeq = 0;
  private liveStatusSeen = false;
  private disposed = false;

  constructor(deps: StatusStoreDeps) {
    this.notify = deps.notify;
    this.api = deps.api ?? larkApi;
    this.callbacks = deps.callbacks ?? {};
  }

  readonly getSnapshot = (): StatusSnapshot => this.store.getSnapshot();

  readonly subscribe = (listener: StoreListener): (() => void) => this.store.subscribe(listener);

  readonly getStatus = (): RuntimeStatus => this.store.getSnapshot().status;

  readonly hasSeenLiveStatus = (): boolean => this.liveStatusSeen;

  setCallbacks(callbacks: StatusTransitionCallbacks): void {
    this.callbacks = callbacks;
  }

  readonly setApplyingChanges = (applying: boolean): void => {
    if (this.disposed) return;
    this.store.update((prev) => (prev.applyingChanges === applying ? prev : { ...prev, applyingChanges: applying }));
  };

  readonly receiveLiveStatus = (raw: RuntimeStatus): void => {
    if (this.disposed) return;
    this.liveStatusSeen = true;
    this.statusEpoch += 1;
    this.commitStatus(raw);
  };

  async hydrate(isActive: () => boolean = () => true): Promise<void> {
    const initEpoch = this.statusEpoch;
    const initSeq = ++this.refreshSeq;
    const nextStatus = await this.api.getStatus();
    if (
      this.disposed ||
      !isActive() ||
      this.liveStatusSeen ||
      this.statusEpoch !== initEpoch ||
      initSeq < this.committedRefreshSeq
    ) {
      return;
    }
    this.committedRefreshSeq = initSeq;
    this.commitStatus(nextStatus);
  }

  readonly refresh = async (): Promise<void> => {
    const epoch = this.statusEpoch;
    const seq = ++this.refreshSeq;
    const next = await this.api.getStatus();
    if (this.disposed || this.statusEpoch !== epoch || seq < this.committedRefreshSeq) {
      return;
    }
    this.committedRefreshSeq = seq;
    this.commitStatus(next);
  };

  readonly toggleVpn = async (): Promise<void> => {
    const snap = this.store.getSnapshot();
    if (this.disposed || snap.togglingVpn || snap.switchingProfileId !== null || snap.status.state === "connecting") {
      return;
    }
    const shouldDisconnect = isVpnActiveState(snap.status.state);
    this.statusEpoch += 1;
    this.store.update((prev) => ({
      ...prev,
      togglingVpn: true,
      vpnAction: shouldDisconnect ? "disconnecting" : "connecting",
    }));
    try {
      const next = shouldDisconnect ? await this.api.disconnectVpn() : await this.api.connectVpn();
      if (!this.disposed) {
        this.statusEpoch += 1;
        this.commitStatus(next);
      }
    } catch (err) {
      if (!this.disposed) {
        this.notify(formatError(err), "error");
        await this.recoverStatusAfterError();
      }
    } finally {
      if (!this.disposed) {
        this.store.update((prev) => ({
          ...prev,
          togglingVpn: false,
          vpnAction: null,
        }));
      }
    }
  };

  readonly switchProfile = async (profileId: string): Promise<void> => {
    const snap = this.store.getSnapshot();
    if (this.disposed || snap.switchingProfileId !== null || snap.togglingVpn) {
      return;
    }
    this.statusEpoch += 1;
    this.store.update((prev) => ({ ...prev, switchingProfileId: profileId }));
    try {
      const next = await this.api.switchProfile(profileId);
      if (!this.disposed) {
        this.statusEpoch += 1;
        this.commitStatus(next);
      }
    } catch (err) {
      if (!this.disposed) {
        this.notify(formatError(err), "error");
        await this.recoverStatusAfterError();
      }
    } finally {
      if (!this.disposed) {
        this.store.update((prev) => ({ ...prev, switchingProfileId: null }));
      }
    }
  };

  dispose(): void {
    this.disposed = true;
  }

  private commitStatus(raw: RuntimeStatus): void {
    if (this.disposed) return;
    const prevState = this.store.getSnapshot().status.state;
    const normalized = normalizeStatus(raw);
    this.store.update((prev) => ({ ...prev, status: normalized }));
    this.callbacks.onActiveProfileSynced?.(normalized.activeProfileId);
    if (normalized.state === "disconnected" || normalized.state === "error") {
      this.callbacks.onDisconnected?.();
      return;
    }
    if (!isVpnActiveState(prevState) && isVpnActiveState(normalized.state)) {
      this.callbacks.onBecameActive?.();
    }
  }

  private async recoverStatusAfterError(): Promise<void> {
    const fallbackEpoch = this.statusEpoch;
    try {
      const fallback = await this.api.getStatus();
      if (!this.disposed && this.statusEpoch === fallbackEpoch) {
        this.commitStatus(fallback);
      }
    } catch {
      // Ignore secondary refresh error after reporting original failure.
    }
  }
}
