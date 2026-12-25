/**
 * Plain-TS owner for settings, profiles, app rules, network rules, and per-rule busy locks.
 * Serializes settings updates, merges live latencies and in-flight optimistic rule edits,
 * and rolls back failed optimistic mutations without clobbering concurrent edits.
 */

import { DEFAULT_SETTINGS } from "@/shared/api/defaults";
import { larkApi } from "@/shared/api/tauri";
import type { AppRule, AppSettings, NetworkRule, Profile, RuntimeStatus } from "@/shared/api/types";
import { formatError } from "@/shared/i18n";
import { getRuleBusyKey } from "@/shared/lib/app-matching";
import type { RestartHintsTracker } from "./restartHints";
import { ObservableStore, type StoreListener } from "./store";

export interface ConfigSnapshot {
  settings: AppSettings;
  profiles: Profile[];
  appRules: AppRule[];
  networkRules: NetworkRule[];
  busyAppKeys: Set<string>;
}

export interface ConfigApi {
  getSettings: () => Promise<AppSettings>;
  updateSettings: (next: AppSettings) => Promise<AppSettings>;
  listProfiles: () => Promise<Profile[]>;
  listAppRules: () => Promise<AppRule[]>;
  saveAppRule: (rule: AppRule) => Promise<AppRule>;
  deleteAppRule: (appId: string) => Promise<void>;
  listNetworkRules: () => Promise<NetworkRule[]>;
}

export interface ConfigStoreDeps {
  notify: (msg: string, tone?: "info" | "ok" | "error") => void;
  getStatus: () => RuntimeStatus;
  hasSeenLiveStatus: () => boolean;
  refreshStatus: () => Promise<void>;
  restartHints: RestartHintsTracker;
  api?: ConfigApi;
}

function mergeProfilesWithLiveLatencies(
  incoming: Profile[],
  prev: Profile[],
  latencyUpdatedAt: Map<string, number>,
  requestStartedAt: number,
): Profile[] {
  const incomingIds = new Set(incoming.map((p) => p.id));
  for (const id of Array.from(latencyUpdatedAt.keys())) {
    if (!incomingIds.has(id)) {
      latencyUpdatedAt.delete(id);
    }
  }
  if (prev.length === 0) return incoming;
  const byId = new Map(prev.map((p) => [p.id, p]));
  return incoming.map((p) => {
    const existing = byId.get(p.id);
    if (!existing) return p;
    if (existing.server !== p.server || existing.port !== p.port || existing.protocol !== p.protocol) {
      latencyUpdatedAt.delete(p.id);
      return p;
    }
    return (latencyUpdatedAt.get(p.id) ?? 0) >= requestStartedAt ? { ...p, latencyMs: existing.latencyMs } : p;
  });
}

function applyLatencyUpdates(prev: Profile[], updates: Record<string, number | null>): Profile[] {
  let changed = false;
  const next = prev.map((prof) => {
    if (!Object.hasOwn(updates, prof.id)) {
      return prof;
    }
    const raw = updates[prof.id];
    const latencyMs = typeof raw === "number" && Number.isFinite(raw) ? raw : null;
    if (prof.latencyMs === latencyMs) return prof;
    changed = true;
    return { ...prof, latencyMs };
  });
  return changed ? next : prev;
}

function mergeFetchedAppRulesWithBusy(fetched: AppRule[], prevSnapshot: AppRule[], busy: Set<string>): AppRule[] {
  if (busy.size === 0) return fetched;

  const isBusy = (r: AppRule) => busy.has(getRuleBusyKey(r)) || busy.has(`rule:${r.id}`);
  const prevBusyByKey = new Map<string, AppRule>();
  const prevBusyById = new Map<string, AppRule>();
  for (const r of prevSnapshot) {
    if (isBusy(r)) {
      prevBusyByKey.set(getRuleBusyKey(r), r);
      prevBusyById.set(r.id, r);
    }
  }

  const usedBusyIds = new Set<string>();
  const merged: AppRule[] = [];
  for (const r of fetched) {
    if (!isBusy(r)) {
      merged.push(r);
      continue;
    }
    const optimistic = prevBusyById.get(r.id) ?? prevBusyByKey.get(getRuleBusyKey(r));
    if (optimistic && !usedBusyIds.has(optimistic.id)) {
      usedBusyIds.add(optimistic.id);
      merged.push(optimistic);
    }
  }
  for (const r of prevSnapshot) {
    if (isBusy(r) && !usedBusyIds.has(r.id)) {
      usedBusyIds.add(r.id);
      merged.push(r);
    }
  }
  return merged;
}

function upsertRuleInList(prev: AppRule[], rule: AppRule, matchId?: string): AppRule[] {
  const idx = prev.findIndex((r) => r.id === rule.id || (matchId !== undefined && r.id === matchId));
  if (idx >= 0) {
    const next = [...prev];
    next[idx] = rule;
    return next;
  }
  return [...prev, rule];
}

export class ConfigStore {
  private readonly store = new ObservableStore<ConfigSnapshot>({
    settings: DEFAULT_SETTINGS,
    profiles: [],
    appRules: [],
    networkRules: [],
    busyAppKeys: new Set(),
  });
  private readonly notify: ConfigStoreDeps["notify"];
  private readonly getStatus: ConfigStoreDeps["getStatus"];
  private readonly hasSeenLiveStatus: ConfigStoreDeps["hasSeenLiveStatus"];
  private readonly refreshStatus: ConfigStoreDeps["refreshStatus"];
  private readonly restartHints: RestartHintsTracker;
  private readonly api: ConfigApi;

  private dirtySettings = false;
  private settingsQueue: Promise<void> = Promise.resolve();
  private dirtyProfiles = false;
  private readonly latencyUpdatedAt = new Map<string, number>();
  private dirtyAppRules = false;
  private dirtyNetworkRules = false;
  private readonly busyKeys = new Set<string>();
  private disposed = false;

  constructor(deps: ConfigStoreDeps) {
    this.notify = deps.notify;
    this.getStatus = deps.getStatus;
    this.hasSeenLiveStatus = deps.hasSeenLiveStatus;
    this.refreshStatus = deps.refreshStatus;
    this.restartHints = deps.restartHints;
    this.api = deps.api ?? larkApi;
  }

  readonly getSnapshot = (): ConfigSnapshot => this.store.getSnapshot();

  readonly subscribe = (listener: StoreListener): (() => void) => this.store.subscribe(listener);

  getAppRules(): AppRule[] {
    return this.store.getSnapshot().appRules;
  }

  getSettings(): AppSettings {
    return this.store.getSnapshot().settings;
  }

  async hydrateSettings(isActive: () => boolean = () => true): Promise<void> {
    const loaded = await this.api.getSettings();
    if (this.disposed || !isActive() || this.dirtySettings) return;
    const normalized = this.applyLiveActiveProfile(loaded);
    this.updateSnapshot((prev) => ({ ...prev, settings: normalized }));
  }

  readonly refreshSettings = async (): Promise<void> => {
    this.dirtySettings = true;
    const run = this.settingsQueue.then(async () => {
      if (this.disposed) return;
      const loaded = await this.api.getSettings();
      if (this.disposed) return;
      const normalized = this.applyLiveActiveProfile(loaded);
      this.updateSnapshot((prev) => ({ ...prev, settings: normalized }));
    });
    this.settingsQueue = run.catch(() => {
      // Keep queue chain alive after a rejected refresh.
    });
    await run;
  };

  syncActiveProfileId(profileId: string | null): void {
    this.updateSnapshot((prev) => {
      if (prev.settings.activeProfileId === profileId) return prev;
      return {
        ...prev,
        settings: { ...prev.settings, activeProfileId: profileId },
      };
    });
  }

  readonly updateSettings = async (patch: Partial<AppSettings>): Promise<void> => {
    this.dirtySettings = true;
    const run = this.settingsQueue.then(async () => {
      if (this.disposed) return;
      const optimistic: AppSettings = { ...this.getSettings(), ...patch };
      this.updateSnapshot((prev) => ({ ...prev, settings: optimistic }));
      try {
        const saved = await this.api.updateSettings(optimistic);
        if (this.disposed) return;
        this.updateSnapshot((prev) => ({ ...prev, settings: saved }));
      } catch (err) {
        if (this.disposed) return;
        this.notify(formatError(err), "error");
        try {
          const restored = await this.api.getSettings();
          if (this.disposed) return;
          this.updateSnapshot((prev) => ({ ...prev, settings: restored }));
        } catch {
          // Ignore secondary rollback fetch failure.
        }
      }
    });
    this.settingsQueue = run.catch(() => {
      // Keep queue chain alive after a rejected update.
    });
    await run;
  };

  async hydrateProfiles(isActive: () => boolean = () => true): Promise<void> {
    const requestStartedAt = Date.now();
    const loaded = await this.api.listProfiles();
    if (this.disposed || !isActive() || this.dirtyProfiles) return;
    this.updateSnapshot((prev) => ({
      ...prev,
      profiles: mergeProfilesWithLiveLatencies(loaded, prev.profiles, this.latencyUpdatedAt, requestStartedAt),
    }));
  }

  readonly refreshProfiles = async (): Promise<void> => {
    this.dirtyProfiles = true;
    const requestStartedAt = Date.now();
    const list = await this.api.listProfiles();
    if (this.disposed) return;
    this.updateSnapshot((prev) => ({
      ...prev,
      profiles: mergeProfilesWithLiveLatencies(list, prev.profiles, this.latencyUpdatedAt, requestStartedAt),
    }));
  };

  applyLiveLatencies(updates: Record<string, number | null>): void {
    if (this.disposed) return;
    const now = Date.now();
    for (const id of Object.keys(updates)) {
      this.latencyUpdatedAt.set(id, now);
    }
    this.updateSnapshot((prev) => {
      const nextProfiles = applyLatencyUpdates(prev.profiles, updates);
      if (nextProfiles === prev.profiles) return prev;
      return { ...prev, profiles: nextProfiles };
    });
  }

  hasStaleLatency(staleMs: number, now = Date.now()): boolean {
    const profiles = this.store.getSnapshot().profiles;
    return profiles.some((p) => now - (this.latencyUpdatedAt.get(p.id) ?? 0) >= staleMs);
  }

  async hydrateAppRules(isActive: () => boolean = () => true): Promise<void> {
    const rules = await this.api.listAppRules();
    if (this.disposed || !isActive() || this.dirtyAppRules) return;
    this.updateSnapshot((prev) => ({ ...prev, appRules: rules }));
  }

  readonly refreshAppRules = async (): Promise<void> => {
    this.dirtyAppRules = true;
    const fetched = await this.api.listAppRules();
    if (this.disposed) return;
    const prevRules = this.getAppRules();
    const nextRules = mergeFetchedAppRulesWithBusy(fetched, prevRules, this.busyKeys);
    this.updateSnapshot((prev) => ({ ...prev, appRules: nextRules }));
    this.restartHints.reconcile(prevRules, nextRules);
  };

  readonly setAppRulesOptimistic = (updater: (prev: AppRule[]) => AppRule[]): void => {
    this.dirtyAppRules = true;
    this.updateSnapshot((prev) => ({ ...prev, appRules: updater(prev.appRules) }));
  };

  // Shared per-rule busy lock so Dashboard & AppsPage never race on the same rule.
  readonly saveAppRuleOptimistic = (busyKey: string, rule: AppRule): Promise<boolean> => {
    return this.withBusyKey(busyKey, async () => {
      if (this.disposed) return false;

      const prevSnapshot = this.getAppRules().find((r) => r.id === rule.id || getRuleBusyKey(r) === busyKey) ?? null;
      const wasEnabled = Boolean(prevSnapshot?.enabled);

      this.setAppRulesOptimistic((prev) => upsertRuleInList(prev, rule));

      if (!rule.enabled) {
        this.restartHints.removeKey(busyKey);
      } else if (!wasEnabled) {
        void this.restartHints.captureBaselineForRule(rule);
      }

      try {
        const saved = await this.api.saveAppRule(rule);
        if (this.disposed) return false;
        const prevRules = this.getAppRules();
        const nextRules = upsertRuleInList(prevRules, saved, rule.id);
        this.dirtyAppRules = true;
        this.updateSnapshot((prev) => ({ ...prev, appRules: nextRules }));
        this.restartHints.reconcile(prevRules, nextRules);
        return true;
      } catch (err) {
        if (this.disposed) return false;
        // Roll back only this rule without clobbering concurrent optimistic edits.
        this.setAppRulesOptimistic((prev) => {
          if (prevSnapshot) {
            return prev.map((r) => (r.id === rule.id ? prevSnapshot : r));
          }
          return prev.filter((r) => r.id !== rule.id);
        });
        if (!wasEnabled) {
          this.restartHints.removeKey(busyKey);
        }
        void this.refreshStatus().catch(() => {
          // Best-effort status resync after save failure.
        });
        this.notify(formatError(err), "error");
        return false;
      }
    });
  };

  readonly deleteAppRuleOptimistic = async (busyKey: string, ruleId: string): Promise<void> => {
    await this.withBusyKey(busyKey, async () => {
      if (this.disposed) return false;

      const prevSnapshot = this.getAppRules().find((r) => r.id === ruleId) ?? null;
      this.setAppRulesOptimistic((prev) => prev.filter((r) => r.id !== ruleId));
      this.restartHints.removeKey(busyKey);

      try {
        await this.api.deleteAppRule(ruleId);
        return true;
      } catch (err) {
        if (this.disposed) return false;
        if (prevSnapshot) {
          this.setAppRulesOptimistic((prev) => (prev.some((r) => r.id === ruleId) ? prev : [...prev, prevSnapshot]));
        }
        void this.refreshStatus().catch(() => {
          // Best-effort status resync after delete failure.
        });
        this.notify(formatError(err), "error");
        return false;
      }
    });
  };

  async hydrateNetworkRules(isActive: () => boolean = () => true): Promise<void> {
    const rules = await this.api.listNetworkRules();
    if (this.disposed || !isActive() || this.dirtyNetworkRules) return;
    this.updateSnapshot((prev) => ({ ...prev, networkRules: rules }));
  }

  readonly refreshNetworkRules = async (): Promise<void> => {
    this.dirtyNetworkRules = true;
    const rules = await this.api.listNetworkRules();
    if (this.disposed) return;
    this.updateSnapshot((prev) => ({ ...prev, networkRules: rules }));
  };

  readonly setNetworkRulesOptimistic = (updater: (prev: NetworkRule[]) => NetworkRule[]): void => {
    this.dirtyNetworkRules = true;
    this.updateSnapshot((prev) => ({ ...prev, networkRules: updater(prev.networkRules) }));
  };

  dispose(): void {
    this.disposed = true;
    this.latencyUpdatedAt.clear();
    this.busyKeys.clear();
  }

  private applyLiveActiveProfile(settings: AppSettings): AppSettings {
    if (!this.hasSeenLiveStatus()) return settings;
    return { ...settings, activeProfileId: this.getStatus().activeProfileId };
  }

  private updateSnapshot(updater: (prev: ConfigSnapshot) => ConfigSnapshot): void {
    if (this.disposed) return;
    this.store.update(updater);
  }

  private emitBusyKeys(): void {
    this.updateSnapshot((prev) => ({ ...prev, busyAppKeys: new Set(this.busyKeys) }));
  }

  private async withBusyKey(key: string, task: () => Promise<boolean>): Promise<boolean> {
    if (this.busyKeys.has(key)) return false;
    this.busyKeys.add(key);
    this.emitBusyKeys();
    try {
      return await task();
    } finally {
      this.busyKeys.delete(key);
      this.emitBusyKeys();
    }
  }
}
