import type { UnlistenFn } from "@tauri-apps/api/event";
import { buildMockRuleFromPath, computeMockFolderScopes, mergeMockAppRuleIntoFolder } from "./mock-actions";
import {
  applyMockProfileYaml,
  createInitialMockAppRules,
  createInitialMockLogs,
  createInitialMockNetworkRules,
  createInitialMockProfiles,
  createInitialMockRunningApps,
  createInitialMockServiceStatus,
  createInitialMockSettings,
  createInitialMockStatus,
  createInitialMockTraffic,
  createMockComponentsCheckReport,
  createMockConnections,
  createMockUdpDiagnosticsReport,
  detectMockImportProtocol,
  MOCK_COMPONENT_UPDATE_RESULTS,
  serializeMockProfileYaml,
} from "./mock-fixtures";
import type {
  AppFolderScopeInfo,
  AppRule,
  AppSettings,
  ComponentsCheckReport,
  ComponentUpdateResult,
  EnrichedConnection,
  NetworkRule,
  Profile,
  RunningProcessInfo,
  RuntimeStatus,
  ServiceStatus,
  TrafficSample,
  UdpDiagnosticsReport,
} from "./types";

// Browser-preview mock backend used strictly when running `vite` outside Tauri.

const MOCK_TRAFFIC_INTERVAL_MS = 1_000;
const MOCK_UPDATE_STEP_DELAY_MS = 300;
const MOCK_CONNECT_DELAY_MS = 380;
const MOCK_TEST_SINGLE_DELAY_MS = 240;
const MOCK_TEST_ALL_DELAY_MS = 380;
const MOCK_INSTALL_SERVICE_DELAY_MS = 350;
const MOCK_DIAGNOSTICS_DELAY_MS = 520;
const MOCK_UP_BASE_BPS = 18_000;
const MOCK_UP_JITTER_BPS = 140_000;
const MOCK_DOWN_BASE_BPS = 120_000;
const MOCK_DOWN_JITTER_BPS = 1_850_000;
const MOCK_CONN_UP_JITTER_BYTES = 4_096;
const MOCK_CONN_DOWN_JITTER_BYTES = 24_576;
const MOCK_LATENCY_MIN_MS = 24;
const MOCK_SINGLE_LATENCY_SPAN_MS = 110;
const MOCK_ALL_LATENCY_SPAN_MS = 140;

type Listener<T> = (payload: T) => void;

function waitMs(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export class MockLarkBackend {
  private settings: AppSettings = createInitialMockSettings();
  private profiles: Profile[] = createInitialMockProfiles();
  private appRules: AppRule[] = createInitialMockAppRules();
  private runningApps: RunningProcessInfo[] = createInitialMockRunningApps();
  private networkRules: NetworkRule[] = createInitialMockNetworkRules();
  private connections: EnrichedConnection[] = [];
  private serviceStatus: ServiceStatus = createInitialMockServiceStatus();
  private status: RuntimeStatus = createInitialMockStatus();
  private traffic: TrafficSample = createInitialMockTraffic();
  private logs: string[] = createInitialMockLogs();

  private yamlStore = new Map<string, string>();
  private statusListeners = new Set<Listener<RuntimeStatus>>();
  private trafficListeners = new Set<Listener<TrafficSample>>();
  private connectionListeners = new Set<Listener<EnrichedConnection[]>>();
  private timer: number | null = null;

  constructor() {
    this.startLoop();
  }

  private startLoop() {
    if (typeof window === "undefined") return;
    this.timer = window.setInterval(() => {
      if (this.status.state === "connected") {
        this.tickConnectedTraffic();
      } else if (this.traffic.upBytesPerSec > 0 || this.traffic.downBytesPerSec > 0) {
        this.traffic = {
          ...this.traffic,
          upBytesPerSec: 0,
          downBytesPerSec: 0,
        };
        this.emitTraffic();
      }
    }, MOCK_TRAFFIC_INTERVAL_MS);
  }

  private tickConnectedTraffic() {
    const up = Math.floor(MOCK_UP_BASE_BPS + Math.random() * MOCK_UP_JITTER_BPS);
    const down = Math.floor(MOCK_DOWN_BASE_BPS + Math.random() * MOCK_DOWN_JITTER_BPS);
    this.traffic = {
      upBytesPerSec: up,
      downBytesPerSec: down,
      totalUpload: this.traffic.totalUpload + up,
      totalDownload: this.traffic.totalDownload + down,
    };
    if (this.connections.length > 0) {
      this.connections = this.connections.map((c) => ({
        ...c,
        upload: c.upload + Math.floor(Math.random() * MOCK_CONN_UP_JITTER_BYTES),
        download: c.download + Math.floor(Math.random() * MOCK_CONN_DOWN_JITTER_BYTES),
      }));
      this.emitConnections();
    }
    this.emitTraffic();
  }

  private emitStatus() {
    const snap = { ...this.status, warnings: [...this.status.warnings] };
    for (const fn of this.statusListeners) {
      fn(snap);
    }
  }

  private emitTraffic() {
    const snap = { ...this.traffic };
    for (const fn of this.trafficListeners) {
      fn(snap);
    }
  }

  private emitConnections() {
    const snap = this.connections.map((c) => ({ ...c }));
    for (const fn of this.connectionListeners) {
      fn(snap);
    }
  }

  private recomputeKillSwitchActive(): boolean {
    return this.appRules.some((r) => r.killSwitch && (this.status.state === "connected" || r.killSwitchPersistent));
  }

  subscribeStatus(fn: Listener<RuntimeStatus>): UnlistenFn {
    this.statusListeners.add(fn);
    return () => {
      this.statusListeners.delete(fn);
    };
  }

  subscribeTraffic(fn: Listener<TrafficSample>): UnlistenFn {
    this.trafficListeners.add(fn);
    return () => {
      this.trafficListeners.delete(fn);
    };
  }

  subscribeConnections(fn: Listener<EnrichedConnection[]>): UnlistenFn {
    this.connectionListeners.add(fn);
    return () => {
      this.connectionListeners.delete(fn);
    };
  }

  async getStatus(): Promise<RuntimeStatus> {
    return { ...this.status, warnings: [...this.status.warnings] };
  }

  async connectVpn(): Promise<RuntimeStatus> {
    this.status = { ...this.status, state: "connecting", lastError: null };
    this.emitStatus();
    await waitMs(MOCK_CONNECT_DELAY_MS);
    const active = this.profiles.find((p) => p.id === this.settings.activeProfileId) ?? this.profiles[0] ?? null;
    this.status = {
      ...this.status,
      state: "connected",
      activeProfileId: active?.id ?? null,
      activeProfileName: active?.name ?? null,
      activeProtocol: active?.protocol ?? null,
      mihomoRunning: true,
      interceptorActive: true,
      killSwitchActive: this.appRules.some((r) => r.killSwitch),
    };
    this.logs.push(
      `[${new Date().toTimeString().slice(0, 8)}] INFO  lark::core — Connected (${active?.name ?? "default"})`,
    );
    this.connections = createMockConnections(this.status.activeProfileName);
    this.emitStatus();
    this.emitConnections();
    return this.getStatus();
  }

  async disconnectVpn(): Promise<RuntimeStatus> {
    this.status = {
      ...this.status,
      state: "disconnected",
      mihomoRunning: false,
      interceptorActive: false,
      killSwitchActive: this.appRules.some((r) => r.killSwitch && r.killSwitchPersistent),
    };
    this.connections = [];
    this.traffic = createInitialMockTraffic();
    this.logs.push(`[${new Date().toTimeString().slice(0, 8)}] INFO  lark::core — Disconnected`);
    this.emitStatus();
    this.emitTraffic();
    this.emitConnections();
    return this.getStatus();
  }

  async switchProfile(profileId: string): Promise<RuntimeStatus> {
    const found = this.profiles.find((p) => p.id === profileId);
    if (!found) throw new Error("Профиль не найден");
    this.settings = { ...this.settings, activeProfileId: found.id };
    this.status = {
      ...this.status,
      activeProfileId: found.id,
      activeProfileName: found.name,
      activeProtocol: found.protocol,
    };
    if (this.status.state === "connected") {
      this.connections = createMockConnections(this.status.activeProfileName);
      this.emitConnections();
    }
    this.emitStatus();
    return this.getStatus();
  }

  async listProfiles(): Promise<Profile[]> {
    return this.profiles.map((p) => ({ ...p }));
  }

  async importProfiles(input: string): Promise<Profile[]> {
    const trimmed = input.trim();
    if (!trimmed) throw new Error("Пустой ввод");
    const proto = detectMockImportProtocol(trimmed);
    const created: Profile = {
      id: `prof-${Date.now()}`,
      name: `Imported · ${proto.toUpperCase()}`,
      protocol: proto,
      server: "edge-new.example.net",
      port: 443,
      supportsIpv6: false,
      sourceFormat: trimmed.includes("[Interface]") ? "conf" : "uri",
      subscriptionUrl: null,
      latencyMs: null,
      extraFields: {},
      updatedAt: new Date().toISOString(),
    };
    this.profiles = [...this.profiles, created];
    if (!this.settings.activeProfileId) {
      this.settings.activeProfileId = created.id;
      this.status.activeProfileId = created.id;
      this.status.activeProfileName = created.name;
      this.status.activeProtocol = created.protocol;
      this.emitStatus();
    }
    return [created];
  }

  async saveProfile(profile: Profile): Promise<Profile> {
    const idx = this.profiles.findIndex((p) => p.id === profile.id);
    const updated = { ...profile, updatedAt: new Date().toISOString() };
    if (idx >= 0) {
      this.profiles[idx] = updated;
    } else {
      this.profiles.push(updated);
    }
    return updated;
  }

  async profileToYaml(profileId: string): Promise<string> {
    const existing = this.yamlStore.get(profileId);
    if (existing) return existing;
    const p = this.profiles.find((item) => item.id === profileId);
    if (!p) throw new Error("Профиль не найден");
    return serializeMockProfileYaml(p);
  }

  async updateProfileYaml(profileId: string, yaml: string): Promise<Profile> {
    const p = this.profiles.find((item) => item.id === profileId);
    if (!p) throw new Error("Профиль не найден");
    this.yamlStore.set(profileId, yaml);
    const updated = applyMockProfileYaml(p, yaml);
    this.profiles = this.profiles.map((item) => (item.id === profileId ? updated : item));
    if (this.status.activeProfileId === profileId) {
      this.status = {
        ...this.status,
        activeProfileName: updated.name,
        activeProtocol: updated.protocol,
      };
      this.emitStatus();
    }
    return updated;
  }

  async deleteProfile(profileId: string): Promise<void> {
    this.profiles = this.profiles.filter((p) => p.id !== profileId);
    if (this.settings.activeProfileId === profileId) {
      const next = this.profiles[0] ?? null;
      this.settings.activeProfileId = next?.id ?? null;
      this.status.activeProfileId = next?.id ?? null;
      this.status.activeProfileName = next?.name ?? null;
      this.status.activeProtocol = next?.protocol ?? null;
      this.emitStatus();
    }
  }

  async testProfileDelay(profileId: string): Promise<number | null> {
    await waitMs(MOCK_TEST_SINGLE_DELAY_MS);
    const ms = Math.floor(MOCK_LATENCY_MIN_MS + Math.random() * MOCK_SINGLE_LATENCY_SPAN_MS);
    this.profiles = this.profiles.map((p) => (p.id === profileId ? { ...p, latencyMs: ms } : p));
    return ms;
  }

  async testAllDelays(): Promise<Record<string, number | null>> {
    await waitMs(MOCK_TEST_ALL_DELAY_MS);
    const result: Record<string, number | null> = {};
    this.profiles = this.profiles.map((p) => {
      const ms = Math.floor(MOCK_LATENCY_MIN_MS + Math.random() * MOCK_ALL_LATENCY_SPAN_MS);
      result[p.id] = ms;
      return { ...p, latencyMs: ms };
    });
    return result;
  }

  async listRunningApps(): Promise<RunningProcessInfo[]> {
    return this.runningApps.map((a) => ({ ...a }));
  }

  async listAppRules(): Promise<AppRule[]> {
    return this.appRules.map((r) => ({ ...r }));
  }

  async saveAppRule(rule: AppRule): Promise<AppRule> {
    const idx = this.appRules.findIndex((r) => r.id === rule.id);
    if (idx >= 0) {
      this.appRules[idx] = { ...rule };
    } else {
      this.appRules.push({ ...rule });
    }
    this.status = {
      ...this.status,
      killSwitchActive: this.recomputeKillSwitchActive(),
    };
    this.emitStatus();
    return { ...rule };
  }

  async deleteAppRule(appId: string): Promise<void> {
    this.appRules = this.appRules.filter((r) => r.id !== appId);
    this.status = {
      ...this.status,
      killSwitchActive: this.recomputeKillSwitchActive(),
    };
    this.emitStatus();
  }

  async createAppRuleFromPath(path: string, isFolder: boolean): Promise<AppRule> {
    const rule = buildMockRuleFromPath(path, isFolder);
    this.appRules = [...this.appRules, rule];
    return rule;
  }

  async inspectAppFolderScopes(): Promise<AppFolderScopeInfo[]> {
    return computeMockFolderScopes(this.appRules);
  }

  async expandAppRuleToFolder(appId: string, folderPath: string): Promise<AppRule[]> {
    this.appRules = mergeMockAppRuleIntoFolder(this.appRules, appId, folderPath);
    return this.listAppRules();
  }

  async listNetworkRules(): Promise<NetworkRule[]> {
    return this.networkRules.map((r) => ({ ...r }));
  }

  async saveNetworkRule(rule: NetworkRule): Promise<NetworkRule> {
    const idx = this.networkRules.findIndex((r) => r.id === rule.id);
    if (idx >= 0) {
      this.networkRules[idx] = { ...rule };
    } else {
      this.networkRules.push({ ...rule });
    }
    return { ...rule };
  }

  async deleteNetworkRule(ruleId: string): Promise<void> {
    this.networkRules = this.networkRules.filter((r) => r.id !== ruleId);
  }

  async getSettings(): Promise<AppSettings> {
    return { ...this.settings };
  }

  async updateSettings(next: AppSettings): Promise<AppSettings> {
    this.settings = { ...next };
    this.status = {
      ...this.status,
      standardPort: next.standardPort,
      strictPort: next.strictPort,
    };
    this.emitStatus();
    return { ...this.settings };
  }

  async listConnections(): Promise<EnrichedConnection[]> {
    return this.connections.map((c) => ({ ...c }));
  }

  async closeConnection(id: string): Promise<void> {
    this.connections = this.connections.filter((c) => c.id !== id);
    this.emitConnections();
  }

  async closeAllConnections(): Promise<void> {
    this.connections = [];
    this.emitConnections();
  }

  async getLogs(): Promise<string[]> {
    return [...this.logs];
  }

  async getServiceStatus(): Promise<ServiceStatus> {
    return { ...this.serviceStatus };
  }

  async installService(): Promise<ServiceStatus> {
    await waitMs(MOCK_INSTALL_SERVICE_DELAY_MS);
    this.serviceStatus = {
      ...this.serviceStatus,
      installed: true,
      running: true,
      pipeConnected: true,
      proxifyreInstalled: true,
      proxifyreRunning: true,
      ndisrdRunning: true,
    };
    this.status = { ...this.status, serviceConnected: true };
    this.emitStatus();
    return { ...this.serviceStatus };
  }

  async uninstallService(): Promise<ServiceStatus> {
    await waitMs(MOCK_UPDATE_STEP_DELAY_MS);
    this.serviceStatus = {
      ...this.serviceStatus,
      installed: false,
      running: false,
      pipeConnected: false,
      wfpDynamicActive: false,
    };
    this.status = { ...this.status, serviceConnected: false };
    this.emitStatus();
    return { ...this.serviceStatus };
  }

  async runUdpDiagnostics(): Promise<UdpDiagnosticsReport> {
    await waitMs(MOCK_DIAGNOSTICS_DELAY_MS);
    return createMockUdpDiagnosticsReport();
  }

  async checkComponentUpdates(): Promise<ComponentsCheckReport> {
    return createMockComponentsCheckReport();
  }

  async updateMihomoComponent(): Promise<ComponentUpdateResult> {
    return { ...MOCK_COMPONENT_UPDATE_RESULTS.mihomo };
  }

  async updateProxifyreComponent(): Promise<ComponentUpdateResult> {
    return { ...MOCK_COMPONENT_UPDATE_RESULTS.proxifyre };
  }

  async updateGeodbComponent(): Promise<ComponentUpdateResult> {
    return { ...MOCK_COMPONENT_UPDATE_RESULTS.geodb };
  }

  dispose() {
    if (this.timer !== null) {
      window.clearInterval(this.timer);
      this.timer = null;
    }
  }
}

let mockBackendInstance: MockLarkBackend | null = null;

export function getMockBackend(): MockLarkBackend {
  if (!import.meta.env.DEV) {
    throw new Error("Tauri runtime is required in production builds");
  }
  mockBackendInstance ??= new MockLarkBackend();
  return mockBackendInstance;
}
