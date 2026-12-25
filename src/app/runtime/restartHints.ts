/**
 * Plain-TS tracker for per-app restart hint badges when VPN rules are active.
 * Owns baseline PID snapshots and guards async process probes with clear epochs and sequences.
 * Invariant: never notifies subscribers after `dispose()` and drops stale responses deterministically.
 */

import { larkApi } from "@/shared/api/tauri";
import type { AppRule, RunningProcessInfo, RuntimeStatus } from "@/shared/api/types";
import { collectActivePidsForRule, getRuleBusyKey, ruleMatchesProcess } from "@/shared/lib/app-matching";
import { isVpnActiveState } from "@/shared/lib/format";
import { ObservableStore, type StoreListener } from "./store";

export interface RestartHintsApi {
  listRunningApps: () => Promise<RunningProcessInfo[]>;
}

export interface RestartHintsDeps {
  getStatus: () => RuntimeStatus;
  getAppRules: () => AppRule[];
  api?: RestartHintsApi;
}

function ensureArray<T>(raw: T[] | null | undefined): T[] {
  return Array.isArray(raw) ? raw : [];
}

function setsEqual(a: Set<string>, b: Set<string>): boolean {
  if (a.size !== b.size) return false;
  for (const item of a) {
    if (!b.has(item)) return false;
  }
  return true;
}

function filterAliveBaselinePids(
  baselinePids: Set<number>,
  rule: AppRule,
  processes: RunningProcessInfo[],
): Set<number> {
  const alivePids = new Set<number>();
  for (const item of processes) {
    if (
      item &&
      typeof item === "object" &&
      item.hasActiveSockets &&
      baselinePids.has(item.pid) &&
      ruleMatchesProcess(rule, item)
    ) {
      alivePids.add(item.pid);
    }
  }
  return alivePids;
}

export class RestartHintsTracker {
  private readonly store = new ObservableStore<Set<string>>(new Set());
  private readonly baselines = new Map<string, Set<number>>();
  private readonly perKeySeq = new Map<string, number>();
  private readonly getStatus: () => RuntimeStatus;
  private readonly getAppRules: () => AppRule[];
  private readonly api: RestartHintsApi;

  private latestRunningProcesses: RunningProcessInfo[] | null = null;
  private clearEpoch = 0;
  private bulkBaselineSeq = 0;
  private singleBaselineSeq = 0;
  private disposed = false;

  constructor(deps: RestartHintsDeps) {
    this.getStatus = deps.getStatus;
    this.getAppRules = deps.getAppRules;
    this.api = deps.api ?? larkApi;
  }

  readonly getSnapshot = (): Set<string> => this.store.getSnapshot();

  readonly subscribe = (listener: StoreListener): (() => void) => this.store.subscribe(listener);

  readonly reportRunningProcesses = (processes: RunningProcessInfo[]): void => {
    const list = ensureArray(processes);
    this.latestRunningProcesses = list;
    if (this.baselines.size === 0) return;

    const rules = this.getAppRules();
    for (const [key, baselinePids] of Array.from(this.baselines.entries())) {
      const rule = rules.find((r) => r.enabled && getRuleBusyKey(r) === key);
      if (!rule) {
        this.baselines.delete(key);
        continue;
      }
      const alivePids = filterAliveBaselinePids(baselinePids, rule, list);
      if (alivePids.size === 0) {
        this.baselines.delete(key);
      } else if (alivePids.size !== baselinePids.size) {
        this.baselines.set(key, alivePids);
      }
    }
    this.syncKeys();
  };

  async captureBaselineForRule(rule: AppRule): Promise<void> {
    if (this.disposed || !isVpnActiveState(this.getStatus().state) || !rule.enabled) return;

    const busyKey = getRuleBusyKey(rule);
    if (this.latestRunningProcesses) {
      const pids = collectActivePidsForRule(rule, this.latestRunningProcesses);
      if (pids.size > 0) {
        this.baselines.set(busyKey, pids);
        this.syncKeys();
      }
    }

    const epoch = this.clearEpoch;
    const reqSeq = ++this.singleBaselineSeq;
    this.perKeySeq.set(busyKey, reqSeq);
    // Probe fresh running processes so stale cached PIDs cannot hide new sockets.
    try {
      const fresh = await this.api.listRunningApps();
      if (this.disposed || epoch !== this.clearEpoch || this.perKeySeq.get(busyKey) !== reqSeq) {
        return;
      }
      const list = ensureArray(fresh);
      this.reportRunningProcesses(list);
      const currentRule = this.getAppRules().find((r) => r.enabled && getRuleBusyKey(r) === busyKey);
      if (!isVpnActiveState(this.getStatus().state) || !currentRule) {
        return;
      }
      const pids = collectActivePidsForRule(currentRule, list);
      if (pids.size > 0) {
        this.baselines.set(busyKey, pids);
      } else {
        this.baselines.delete(busyKey);
      }
      this.syncKeys();
    } catch {
      // Best-effort process probe for optional restart hint badges.
    }
  }

  async captureBaselinesForEnabledRules(): Promise<void> {
    if (this.disposed) return;

    const epoch = this.clearEpoch;
    const reqSeq = ++this.bulkBaselineSeq;
    try {
      const fresh = await this.api.listRunningApps();
      if (this.disposed || epoch !== this.clearEpoch || reqSeq !== this.bulkBaselineSeq) {
        return;
      }
      const list = ensureArray(fresh);
      this.reportRunningProcesses(list);
      if (!isVpnActiveState(this.getStatus().state)) return;

      for (const rule of this.getAppRules()) {
        if (!rule.enabled) continue;
        const pids = collectActivePidsForRule(rule, list);
        if (pids.size === 0) continue;
        const key = getRuleBusyKey(rule);
        const existing = this.baselines.get(key);
        if (existing) {
          for (const pid of pids) existing.add(pid);
        } else {
          this.baselines.set(key, pids);
        }
      }
      this.syncKeys();
    } catch {
      // Best-effort process probe for optional restart hint badges.
    }
  }

  clear(): void {
    this.clearEpoch += 1;
    this.perKeySeq.clear();
    if (this.baselines.size === 0) return;
    this.baselines.clear();
    this.syncKeys();
  }

  removeKey(busyKey: string): void {
    this.perKeySeq.delete(busyKey);
    if (this.baselines.delete(busyKey)) {
      this.syncKeys();
    }
  }

  reconcile(prevRules: AppRule[], nextRules: AppRule[]): void {
    if (this.disposed) return;

    const prevEnabledKeys = new Set(prevRules.filter((r) => r.enabled).map((r) => getRuleBusyKey(r)));
    const nextEnabledKeys = new Set(nextRules.filter((r) => r.enabled).map((r) => getRuleBusyKey(r)));
    let removedAny = false;
    for (const key of Array.from(this.baselines.keys())) {
      if (!nextEnabledKeys.has(key)) {
        this.baselines.delete(key);
        this.perKeySeq.delete(key);
        removedAny = true;
      }
    }
    if (removedAny) {
      this.syncKeys();
    }
    for (const rule of nextRules) {
      const key = getRuleBusyKey(rule);
      if (rule.enabled && !prevEnabledKeys.has(key)) {
        void this.captureBaselineForRule(rule);
      }
    }
  }

  dispose(): void {
    this.disposed = true;
    this.clearEpoch += 1;
    this.perKeySeq.clear();
    this.baselines.clear();
  }

  private syncKeys(): void {
    if (this.disposed) return;
    const prev = this.store.getSnapshot();
    const next = new Set(this.baselines.keys());
    if (setsEqual(prev, next)) return;
    this.store.set(next);
  }
}
