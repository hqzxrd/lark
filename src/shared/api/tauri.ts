import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { open as openDialog } from "@tauri-apps/plugin-dialog";
import type {
  AppFolderScopeInfo,
  AppRule,
  AppSettings,
  ComponentProgressEvent,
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

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

// ---------------------------------------------------------------------------
// Browser-preview mock backend (used strictly when running `vite` outside Tauri)
// ---------------------------------------------------------------------------

type Listener<T> = (payload: T) => void;

class MockLarkBackend {
  private settings: AppSettings = {
    ruDirect: true,
    activeProfileId: "prof-nl-vless",
    standardPort: 10808,
    strictPort: 10809,
    mihomoPath: null,
    proxifyreDir: null,
    ipv6Policy: "rejectWhenUnsupported",
    blockQuic: true,
    bindPhysicalInterface: true,
    protectedDns: false,
    minimizeToTray: true,
    autostart: false,
    theme: "dark",
    logLevel: "info",
  };

  private profiles: Profile[] = [
    {
      id: "prof-nl-vless",
      name: "Amsterdam · Reality",
      protocol: "vless",
      server: "nl-edge-01.example.net",
      port: 443,
      supportsIpv6: true,
      sourceFormat: "uri",
      subscriptionUrl: null,
      latencyMs: 42,
      extraFields: { flow: "xtls-rprx-vision", tls: true },
      updatedAt: new Date().toISOString(),
    },
    {
      id: "prof-fi-awg",
      name: "Helsinki · AWG",
      protocol: "amneziawg",
      server: "fi-wg-02.example.net",
      port: 51820,
      supportsIpv6: false,
      sourceFormat: "conf",
      subscriptionUrl: null,
      latencyMs: 28,
      extraFields: { mtu: 1320 },
      updatedAt: new Date().toISOString(),
    },
    {
      id: "prof-de-hy2",
      name: "Frankfurt · Hysteria2",
      protocol: "hysteria2",
      server: "de-hy2-04.example.net",
      port: 8443,
      supportsIpv6: true,
      sourceFormat: "yaml",
      subscriptionUrl: null,
      latencyMs: 56,
      extraFields: { up: "100 Mbps", down: "500 Mbps" },
      updatedAt: new Date().toISOString(),
    },
  ];

  private appRules: AppRule[] = [
    {
      id: "app-firefox",
      displayName: "Firefox",
      target: {
        kind: "exactPath",
        path: "C:\\Program Files\\Mozilla Firefox\\firefox.exe",
      },
      enabled: true,
      killSwitch: false,
      killSwitchPersistent: false,
      tcpOnly: false,
      pinned: true,
      iconDataUrl: null,
    },
    {
      id: "app-discord",
      displayName: "Discord",
      target: {
        kind: "wildcardPattern",
        pattern: "C:\\Users\\User\\AppData\\Local\\Discord\\app-*\\Discord.exe",
      },
      enabled: true,
      killSwitch: false,
      killSwitchPersistent: false,
      tcpOnly: false,
      pinned: true,
      iconDataUrl: null,
    },
    {
      id: "app-claude",
      displayName: "Claude",
      target: {
        kind: "exactPath",
        path: "C:\\Users\\User\\AppData\\Local\\AnthropicClaude\\claude.exe",
      },
      enabled: true,
      killSwitch: true,
      killSwitchPersistent: true,
      tcpOnly: false,
      pinned: true,
      iconDataUrl: null,
    },
  ];

  private runningApps: RunningProcessInfo[] = [
    {
      pid: 4102,
      name: "firefox.exe",
      displayName: "Firefox",
      executablePath: "C:\\Program Files\\Mozilla Firefox\\firefox.exe",
      suggestedTarget: {
        kind: "exactPath",
        path: "C:\\Program Files\\Mozilla Firefox\\firefox.exe",
      },
      packageFamilyName: null,
      iconDataUrl: null,
      hasActiveSockets: true,
      isElevatedOrProtected: false,
    },
    {
      pid: 6210,
      name: "Discord.exe",
      displayName: "Discord",
      executablePath:
        "C:\\Users\\User\\AppData\\Local\\Discord\\app-1.0.9175\\Discord.exe",
      suggestedTarget: {
        kind: "wildcardPattern",
        pattern: "C:\\Users\\User\\AppData\\Local\\Discord\\app-*\\Discord.exe",
      },
      packageFamilyName: null,
      iconDataUrl: null,
      hasActiveSockets: false,
      isElevatedOrProtected: false,
    },
    {
      pid: 7824,
      name: "Telegram.exe",
      displayName: "Telegram Desktop",
      executablePath: "C:\\Users\\User\\AppData\\Roaming\\Telegram Desktop\\Telegram.exe",
      suggestedTarget: {
        kind: "exactPath",
        path: "C:\\Users\\User\\AppData\\Roaming\\Telegram Desktop\\Telegram.exe",
      },
      packageFamilyName: null,
      iconDataUrl: null,
      hasActiveSockets: true,
      isElevatedOrProtected: false,
    },
    {
      pid: 9308,
      name: "chrome.exe",
      displayName: "Google Chrome",
      executablePath: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
      suggestedTarget: {
        kind: "exactPath",
        path: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
      },
      packageFamilyName: null,
      iconDataUrl: null,
      hasActiveSockets: false,
      isElevatedOrProtected: false,
    },
  ];

  private networkRules: NetworkRule[] = [
    {
      id: "rule-1",
      matchType: "domainSuffix",
      value: "local.lan",
      action: "direct",
      enabled: true,
      comment: "Локальная сеть",
    },
    {
      id: "rule-2",
      matchType: "domainSuffix",
      value: "claude.ai",
      action: "proxy",
      enabled: true,
      comment: null,
    },
    {
      id: "rule-3",
      matchType: "ipCidr",
      value: "192.168.0.0/16",
      action: "direct",
      enabled: true,
      comment: null,
    },
  ];

  private connections: EnrichedConnection[] = [];

  private serviceStatus: ServiceStatus = {
    installed: true,
    running: true,
    pipeConnected: true,
    proxifyreInstalled: true,
    proxifyreRunning: true,
    proxifyreVersion: "1.0.24",
    proxifyreStartType: "DEMAND_START",
    ndisrdRunning: true,
    wfpDynamicActive: true,
    activeNrptCount: 0,
  };

  private status: RuntimeStatus = {
    state: "disconnected",
    activeProfileId: "prof-nl-vless",
    activeProfileName: "Amsterdam · Reality",
    activeProtocol: "vless",
    mihomoVersion: "v1.19.6",
    mihomoRunning: false,
    interceptorActive: false,
    proxifyreVersion: "1.0.24",
    serviceConnected: true,
    killSwitchActive: true,
    standardPort: 10808,
    strictPort: 10809,
    portableDir: "C:\\Tools\\Lark\\config",
    portableWritable: true,
    warnings: [],
    lastError: null,
  };

  private traffic: TrafficSample = {
    upBytesPerSec: 0,
    downBytesPerSec: 0,
    totalUpload: 0,
    totalDownload: 0,
  };

  private logs: string[] = [
    "[12:00:01] INFO  lark::app — Portable config: C:\\Tools\\Lark\\config",
    "[12:00:01] INFO  lark::service — Connected to lark-service pipe",
    "[12:00:02] INFO  lark::core — Loaded 3 profiles, 3 app rules, 3 network rules",
  ];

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
        const up = Math.floor(18_000 + Math.random() * 140_000);
        const down = Math.floor(120_000 + Math.random() * 1_850_000);
        this.traffic = {
          upBytesPerSec: up,
          downBytesPerSec: down,
          totalUpload: this.traffic.totalUpload + up,
          totalDownload: this.traffic.totalDownload + down,
        };
        if (this.connections.length > 0) {
          this.connections = this.connections.map((c) => ({
            ...c,
            upload: c.upload + Math.floor(Math.random() * 4096),
            download: c.download + Math.floor(Math.random() * 24576),
          }));
          this.emitConnections();
        }
        this.emitTraffic();
      } else if (this.traffic.upBytesPerSec > 0 || this.traffic.downBytesPerSec > 0) {
        this.traffic = {
          ...this.traffic,
          upBytesPerSec: 0,
          downBytesPerSec: 0,
        };
        this.emitTraffic();
      }
    }, 1000);
  }

  private emitStatus() {
    const snap = { ...this.status, warnings: [...this.status.warnings] };
    this.statusListeners.forEach((fn) => fn(snap));
  }

  private emitTraffic() {
    const snap = { ...this.traffic };
    this.trafficListeners.forEach((fn) => fn(snap));
  }

  private emitConnections() {
    const snap = this.connections.map((c) => ({ ...c }));
    this.connectionListeners.forEach((fn) => fn(snap));
  }

  private seedConnections() {
    const now = new Date().toISOString();
    this.connections = [
      {
        id: "conn-1",
        appId: "app-firefox",
        appName: "Firefox",
        appIcon: null,
        sourceProcess: "firefox.exe",
        host: "github.com",
        sniffHost: "github.com",
        destinationIp: "140.82.121.4",
        destinationPort: "443",
        network: "tcp",
        inboundName: "standard-mixed",
        rule: "MATCH",
        chains: ["PROXY", this.status.activeProfileName ?? "Active"],
        upload: 64_200,
        download: 1_240_800,
        start: now,
      },
      {
        id: "conn-2",
        appId: "app-discord",
        appName: "Discord",
        appIcon: null,
        sourceProcess: "Discord.exe",
        host: "",
        sniffHost: "gateway.discord.gg",
        destinationIp: "162.159.135.234",
        destinationPort: "443",
        network: "udp",
        inboundName: "standard-mixed",
        rule: "MATCH",
        chains: ["PROXY", this.status.activeProfileName ?? "Active"],
        upload: 218_400,
        download: 892_100,
        start: now,
      },
      {
        id: "conn-3",
        appId: "app-claude",
        appName: "Claude",
        appIcon: null,
        sourceProcess: "claude.exe",
        host: "api.anthropic.com",
        sniffHost: "api.anthropic.com",
        destinationIp: "160.79.104.10",
        destinationPort: "443",
        network: "tcp",
        inboundName: "strict-socks",
        rule: "IN-NAME(strict-socks)",
        chains: ["PROXY", this.status.activeProfileName ?? "Active"],
        upload: 42_100,
        download: 310_900,
        start: now,
      },
      {
        id: "conn-4",
        appId: "app-firefox",
        appName: "Firefox",
        appIcon: null,
        sourceProcess: "firefox.exe",
        host: "ya.ru",
        sniffHost: "ya.ru",
        destinationIp: "77.88.55.242",
        destinationPort: "443",
        network: "tcp",
        inboundName: "standard-mixed",
        rule: "DOMAIN-SUFFIX(ru)",
        chains: ["DIRECT"],
        upload: 12_800,
        download: 184_500,
        start: now,
      },
    ];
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
    await new Promise((r) => setTimeout(r, 380));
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
    this.logs.push(`[${new Date().toTimeString().slice(0, 8)}] INFO  lark::core — Connected (${active?.name ?? "default"})`);
    this.seedConnections();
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
    this.traffic = { upBytesPerSec: 0, downBytesPerSec: 0, totalUpload: 0, totalDownload: 0 };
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
      this.seedConnections();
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
    const proto = trimmed.toLowerCase().startsWith("vless://")
      ? "vless"
      : trimmed.toLowerCase().startsWith("hysteria2://") || trimmed.toLowerCase().startsWith("hy2://")
        ? "hysteria2"
        : trimmed.includes("[Interface]")
          ? "amneziawg"
          : "trojan";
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
    return [
      `name: "${p.name}"`,
      `type: ${p.protocol}`,
      `server: ${p.server}`,
      `port: ${p.port}`,
      `udp: true`,
      `ip-version: ${p.supportsIpv6 ? "dual" : "ipv4"}`,
    ].join("\n");
  }

  async updateProfileYaml(profileId: string, yaml: string): Promise<Profile> {
    const p = this.profiles.find((item) => item.id === profileId);
    if (!p) throw new Error("Профиль не найден");
    this.yamlStore.set(profileId, yaml);
    const nameMatch = yaml.match(/^name:\s*["']?(.+?)["']?$/m);
    const serverMatch = yaml.match(/^server:\s*(.+)$/m);
    const portMatch = yaml.match(/^port:\s*(\d+)$/m);
    const updated: Profile = {
      ...p,
      name: nameMatch ? nameMatch[1].trim() : p.name,
      server: serverMatch ? serverMatch[1].trim() : p.server,
      port: portMatch ? Number(portMatch[1]) : p.port,
      updatedAt: new Date().toISOString(),
    };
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
    await new Promise((r) => setTimeout(r, 240));
    const ms = Math.floor(24 + Math.random() * 110);
    this.profiles = this.profiles.map((p) =>
      p.id === profileId ? { ...p, latencyMs: ms } : p
    );
    return ms;
  }

  async testAllDelays(): Promise<Record<string, number | null>> {
    await new Promise((r) => setTimeout(r, 380));
    const result: Record<string, number | null> = {};
    this.profiles = this.profiles.map((p) => {
      const ms = Math.floor(24 + Math.random() * 140);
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
      killSwitchActive: this.appRules.some(
        (r) => r.killSwitch && (this.status.state === "connected" || r.killSwitchPersistent)
      ),
    };
    this.emitStatus();
    return { ...rule };
  }

  async deleteAppRule(appId: string): Promise<void> {
    this.appRules = this.appRules.filter((r) => r.id !== appId);
    this.status = {
      ...this.status,
      killSwitchActive: this.appRules.some(
        (r) =>
          r.killSwitch &&
          (this.status.state === "connected" || r.killSwitchPersistent)
      ),
    };
    this.emitStatus();
  }

  async createAppRuleFromPath(path: string, isFolder: boolean): Promise<AppRule> {
    const parts = path.split(/[\\/]/).filter(Boolean);
    const leaf = parts[parts.length - 1] ?? path;
    const rule: AppRule = {
      id: `app-${Date.now()}`,
      displayName: leaf.replace(/\.exe$/i, ""),
      target: isFolder
        ? { kind: "pathPrefix", prefix: path }
        : { kind: "exactPath", path },
      enabled: true,
      killSwitch: false,
      killSwitchPersistent: false,
      tcpOnly: false,
      pinned: true,
      iconDataUrl: null,
    };
    this.appRules = [...this.appRules, rule];
    return rule;
  }

  async inspectAppFolderScopes(): Promise<AppFolderScopeInfo[]> {
    const out: AppFolderScopeInfo[] = [];
    for (const rule of this.appRules) {
      if (rule.target.kind !== "exactPath") continue;
      const idx = rule.target.path.lastIndexOf("\\");
      if (idx <= 2) continue;
      out.push({
        appId: rule.id,
        folderPath: rule.target.path.slice(0, idx),
        totalExecutables: 2,
        siblingExecutables: ["helper.exe"],
      });
    }
    return out;
  }

  async expandAppRuleToFolder(appId: string, folderPath: string): Promise<AppRule[]> {
    const normFolder = folderPath.replace(/\//g, "\\").replace(/\\+$/, "");
    const lowerPrefix = `${normFolder.toLowerCase()}\\`;
    const primary = this.appRules.find((r) => r.id === appId);
    if (!primary) return this.listAppRules();

    const updatedPrimary: AppRule = {
      ...primary,
      target: { kind: "pathPrefix", prefix: normFolder },
    };
    this.appRules = this.appRules
      .filter((r) => {
        if (r.id === appId) return true;
        if (
          r.target.kind === "exactPath" &&
          r.target.path.replace(/\//g, "\\").toLowerCase().startsWith(lowerPrefix)
        ) {
          updatedPrimary.enabled = updatedPrimary.enabled || r.enabled;
          updatedPrimary.killSwitch = updatedPrimary.killSwitch || r.killSwitch;
          updatedPrimary.killSwitchPersistent =
            updatedPrimary.killSwitchPersistent || r.killSwitchPersistent;
          updatedPrimary.tcpOnly = updatedPrimary.tcpOnly || r.tcpOnly;
          return false;
        }
        return true;
      })
      .map((r) => (r.id === appId ? updatedPrimary : r));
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
    await new Promise((r) => setTimeout(r, 350));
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
    await new Promise((r) => setTimeout(r, 300));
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
    await new Promise((r) => setTimeout(r, 520));
    return {
      socksReachable: true,
      mtu1200Ok: true,
      mtu1350Ok: true,
      mtu1400Ok: false,
      natType: "Endpoint-Independent (Full Cone)",
      mappedAddress: "185.199.110.42:53912",
      notes: ["MTU 1400 фрагментируется на текущем канале; оптимальный MTU <= 1350."],
    };
  }

  dispose() {
    if (this.timer !== null) {
      window.clearInterval(this.timer);
      this.timer = null;
    }
  }
}

let mockBackendInstance: MockLarkBackend | null = null;

function getMockBackend(): MockLarkBackend {
  if (!import.meta.env.DEV) {
    throw new Error("Tauri runtime is required in production builds");
  }
  mockBackendInstance ??= new MockLarkBackend();
  return mockBackendInstance;
}

async function call<T>(
  cmd: string,
  args: Record<string, unknown> | undefined,
  fallback: () => Promise<T>
): Promise<T> {
  if (import.meta.env.DEV && !isTauriRuntime()) {
    return fallback();
  }
  return invoke<T>(cmd, args);
}

export const larkApi = {
  getStatus: () =>
    call<RuntimeStatus>("get_status", undefined, () => getMockBackend().getStatus()),

  connectVpn: () =>
    call<RuntimeStatus>("connect_vpn", undefined, () => getMockBackend().connectVpn()),

  disconnectVpn: () =>
    call<RuntimeStatus>("disconnect_vpn", undefined, () => getMockBackend().disconnectVpn()),

  switchProfile: (profileId: string) =>
    call<RuntimeStatus>("switch_profile", { profileId }, () =>
      getMockBackend().switchProfile(profileId)
    ),

  listProfiles: () =>
    call<Profile[]>("list_profiles", undefined, () => getMockBackend().listProfiles()),

  importProfiles: (input: string) =>
    call<Profile[]>("import_profiles", { input }, () =>
      getMockBackend().importProfiles(input)
    ),

  saveProfile: (profile: Profile) =>
    call<Profile>("save_profile", { profile }, () =>
      getMockBackend().saveProfile(profile)
    ),

  profileToYaml: (profileId: string) =>
    call<string>("profile_to_yaml", { profileId }, () =>
      getMockBackend().profileToYaml(profileId)
    ),

  updateProfileYaml: (profileId: string, yaml: string) =>
    call<Profile>("update_profile_yaml", { profileId, yaml }, () =>
      getMockBackend().updateProfileYaml(profileId, yaml)
    ),

  deleteProfile: (profileId: string) =>
    call<void>("delete_profile", { profileId }, () =>
      getMockBackend().deleteProfile(profileId)
    ),

  testProfileDelay: (profileId: string) =>
    call<number | null>("test_profile_delay", { profileId }, () =>
      getMockBackend().testProfileDelay(profileId)
    ),

  testAllDelays: () =>
    call<Record<string, number | null>>("test_all_delays", undefined, () =>
      getMockBackend().testAllDelays()
    ),

  listRunningApps: () =>
    call<RunningProcessInfo[]>("list_running_apps", undefined, () =>
      getMockBackend().listRunningApps()
    ),

  listAppRules: () =>
    call<AppRule[]>("list_app_rules", undefined, () => getMockBackend().listAppRules()),

  saveAppRule: (rule: AppRule) =>
    call<AppRule>("save_app_rule", { rule }, () => getMockBackend().saveAppRule(rule)),

  deleteAppRule: (appId: string) =>
    call<void>("delete_app_rule", { appId }, () => getMockBackend().deleteAppRule(appId)),

  createAppRuleFromPath: (path: string, isFolder: boolean) =>
    call<AppRule>("create_app_rule_from_path", { path, isFolder }, () =>
      getMockBackend().createAppRuleFromPath(path, isFolder)
    ),

  inspectAppFolderScopes: () =>
    call<AppFolderScopeInfo[]>("inspect_app_folder_scopes", undefined, () =>
      getMockBackend().inspectAppFolderScopes()
    ),

  expandAppRuleToFolder: (appId: string, folderPath: string) =>
    call<AppRule[]>("expand_app_rule_to_folder", { appId, folderPath }, () =>
      getMockBackend().expandAppRuleToFolder(appId, folderPath)
    ),

  listNetworkRules: () =>
    call<NetworkRule[]>("list_network_rules", undefined, () =>
      getMockBackend().listNetworkRules()
    ),

  saveNetworkRule: (rule: NetworkRule) =>
    call<NetworkRule>("save_network_rule", { rule }, () =>
      getMockBackend().saveNetworkRule(rule)
    ),

  deleteNetworkRule: (ruleId: string) =>
    call<void>("delete_network_rule", { ruleId }, () =>
      getMockBackend().deleteNetworkRule(ruleId)
    ),

  getSettings: () =>
    call<AppSettings>("get_settings", undefined, () => getMockBackend().getSettings()),

  updateSettings: (settings: AppSettings) =>
    call<AppSettings>("update_settings", { settings }, () =>
      getMockBackend().updateSettings(settings)
    ),

  listConnections: () =>
    call<EnrichedConnection[]>("list_connections", undefined, () =>
      getMockBackend().listConnections()
    ),

  closeConnection: (id: string) =>
    call<void>("close_connection", { id }, () => getMockBackend().closeConnection(id)),

  closeAllConnections: () =>
    call<void>("close_all_connections", undefined, () =>
      getMockBackend().closeAllConnections()
    ),

  getLogs: () => call<string[]>("get_logs", undefined, () => getMockBackend().getLogs()),

  getServiceStatus: () =>
    call<ServiceStatus>("get_service_status", undefined, () =>
      getMockBackend().getServiceStatus()
    ),

  installService: () =>
    call<ServiceStatus>("install_service", undefined, () =>
      getMockBackend().installService()
    ),

  uninstallService: () =>
    call<ServiceStatus>("uninstall_service", undefined, () =>
      getMockBackend().uninstallService()
    ),

  runUdpDiagnostics: () =>
    call<UdpDiagnosticsReport>("run_udp_diagnostics", undefined, () =>
      getMockBackend().runUdpDiagnostics()
    ),

  disableSystemProxy: () =>
    call<RuntimeStatus>("disable_system_proxy", undefined, () =>
      getMockBackend().getStatus()
    ),

  disableUdpOffload: () =>
    call<RuntimeStatus>("disable_udp_offload", undefined, () =>
      getMockBackend().getStatus()
    ),

  checkComponentUpdates: () =>
    call<ComponentsCheckReport>("check_component_updates", undefined, async () => ({
      mihomo: {
        id: "mihomo",
        installedVersion: "1.19.34",
        latestVersion: "1.19.36",
        updateAvailable: true,
        assetName: "mihomo-windows-amd64-v1.19.36.zip",
        assetSizeBytes: 24_800_000,
        downloadUrl: null,
        sha256Url: null,
        releaseUrl: null,
        error: null,
      },
      proxifyre: {
        id: "proxifyre",
        installedVersion: "2.7.0",
        latestVersion: "2.11.0",
        updateAvailable: true,
        assetName: "ProxiFyre-2.11.0-win-x64.msi",
        assetSizeBytes: 2_270_000,
        downloadUrl: null,
        sha256Url: null,
        releaseUrl: null,
        error: null,
      },
      geodb: {
        id: "geodb",
        installedVersion: "Установлены (12.4 МБ)",
        latestVersion: "latest",
        updateAvailable: true,
        assetName: "geoip.metadb + geosite.dat",
        assetSizeBytes: 13_000_000,
        downloadUrl: null,
        sha256Url: null,
        releaseUrl: null,
        error: null,
      },
    })),

  updateMihomoComponent: () =>
    call<ComponentUpdateResult>("update_mihomo_component", undefined, async () => ({
      component: "mihomo",
      version: "1.19.36",
      message: "Ядро mihomo обновлено до версии 1.19.36",
    })),

  updateProxifyreComponent: () =>
    call<ComponentUpdateResult>("update_proxifyre_component", undefined, async () => ({
      component: "proxifyre",
      version: "2.11.0",
      message: "ProxiFyre обновлён до версии v2.11.0",
    })),

  updateGeodbComponent: () =>
    call<ComponentUpdateResult>("update_geodb_component", undefined, async () => ({
      component: "geodb",
      version: "latest",
      message: "Geo-базы обновлены",
    })),
};

export async function subscribeComponentProgress(
  handler: (event: ComponentProgressEvent) => void
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) {
    return () => {};
  }
  return listen<ComponentProgressEvent>("lark://component-progress", (event) =>
    handler(event.payload)
  );
}

export async function subscribeApplying(
  handler: (applying: boolean) => void
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) {
    return () => {};
  }
  return listen<boolean>("lark://applying", (event) =>
    handler(Boolean(event.payload))
  );
}

export async function subscribeLatencies(
  handler: (updates: Record<string, number | null>) => void
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) {
    return () => {};
  }
  return listen<Record<string, number | null>>("lark://latencies", (event) => {
    if (event.payload && typeof event.payload === "object") {
      handler(event.payload);
    }
  });
}

export async function subscribeStatus(
  handler: (status: RuntimeStatus) => void
): Promise<UnlistenFn> {
  if (import.meta.env.DEV && !isTauriRuntime()) {
    return getMockBackend().subscribeStatus(handler);
  }
  return listen<RuntimeStatus>("lark://status", (event) => handler(event.payload));
}

export async function subscribeTraffic(
  handler: (sample: TrafficSample) => void
): Promise<UnlistenFn> {
  if (import.meta.env.DEV && !isTauriRuntime()) {
    return getMockBackend().subscribeTraffic(handler);
  }
  return listen<TrafficSample>("lark://traffic", (event) => handler(event.payload));
}

export async function subscribeConnections(
  handler: (connections: EnrichedConnection[]) => void
): Promise<UnlistenFn> {
  if (import.meta.env.DEV && !isTauriRuntime()) {
    return getMockBackend().subscribeConnections(handler);
  }
  return listen<EnrichedConnection[]>("lark://connections", (event) =>
    handler(event.payload)
  );
}

// ---------------------------------------------------------------------------
// Dialog wrappers (@tauri-apps/plugin-dialog + clean browser fallback)
// ---------------------------------------------------------------------------

const MAX_IMPORT_FILE_BYTES = 5 * 1024 * 1024;

function normalizeDialogSelection(selected: string | string[] | null): string | null {
  if (typeof selected === "string") return selected;
  if (Array.isArray(selected)) return selected[0] ?? null;
  return null;
}

export async function pickExecutableFile(title = "Выбрать приложение"): Promise<string | null> {
  if (!isTauriRuntime()) {
    const manual = window.prompt("Путь к .exe (preview):", "C:\\Program Files\\App\\app.exe");
    return manual?.trim() || null;
  }
  const selected = await openDialog({
    title,
    multiple: false,
    directory: false,
    filters: [{ name: "Программы", extensions: ["exe"] }],
  });
  return normalizeDialogSelection(selected);
}

export async function pickFolder(title = "Выбрать папку"): Promise<string | null> {
  if (!isTauriRuntime()) {
    const manual = window.prompt("Путь к папке (preview):", "C:\\Games\\MyGame");
    return manual?.trim() || null;
  }
  const selected = await openDialog({
    title,
    multiple: false,
    directory: true,
  });
  return normalizeDialogSelection(selected);
}

export async function pickConfigFilePath(title = "Выбрать конфиг"): Promise<string | null> {
  if (!isTauriRuntime()) {
    const manual = window.prompt("Путь к .conf / .yaml (preview):", "C:\\Configs\\profile.conf");
    return manual?.trim() || null;
  }
  const selected = await openDialog({
    title,
    multiple: false,
    directory: false,
    filters: [{ name: "Профили", extensions: ["conf", "yaml", "yml", "txt"] }],
  });
  return normalizeDialogSelection(selected);
}

export function pickImportFileContent(): Promise<{ name: string; content: string } | null> {
  return new Promise((resolve, reject) => {
    const input = document.createElement("input");
    input.type = "file";
    input.accept = ".conf,.yaml,.yml,.txt";
    input.style.display = "none";

    let settled = false;
    const cleanup = () => {
      input.remove();
    };
    const finishResolve = (val: { name: string; content: string } | null) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(val);
    };
    const finishReject = (err: unknown) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };

    input.addEventListener("change", async () => {
      const file = input.files?.[0];
      if (!file) {
        finishResolve(null);
        return;
      }
      if (file.size > MAX_IMPORT_FILE_BYTES) {
        finishReject(new Error("Файл слишком большой (максимум 5 МБ)"));
        return;
      }
      try {
        const content = await file.text();
        finishResolve({ name: file.name, content });
      } catch (err) {
        finishReject(err);
      }
    });

    input.addEventListener("cancel", () => {
      finishResolve(null);
    });

    try {
      document.body.appendChild(input);
      input.click();
    } catch (err) {
      finishReject(err);
    }
  });
}
