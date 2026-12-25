import type {
  AppRule,
  AppSettings,
  ComponentsCheckReport,
  ComponentUpdateResult,
  EnrichedConnection,
  ManagedComponentId,
  NetworkRule,
  Profile,
  RunningProcessInfo,
  RuntimeStatus,
  ServiceStatus,
  TrafficSample,
  UdpDiagnosticsReport,
} from "./types";

export function createInitialMockSettings(): AppSettings {
  return {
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
}

export function createInitialMockProfiles(): Profile[] {
  const now = new Date().toISOString();
  return [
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
      updatedAt: now,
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
      updatedAt: now,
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
      updatedAt: now,
    },
  ];
}

export function createInitialMockAppRules(): AppRule[] {
  return [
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
}

export function createInitialMockRunningApps(): RunningProcessInfo[] {
  return [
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
      executablePath: "C:\\Users\\User\\AppData\\Local\\Discord\\app-1.0.9175\\Discord.exe",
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
}

export function createInitialMockNetworkRules(): NetworkRule[] {
  return [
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
}

export function createInitialMockServiceStatus(): ServiceStatus {
  return {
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
    firewallProfileDisabled: false,
  };
}

export function createInitialMockStatus(): RuntimeStatus {
  return {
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
}

export function createInitialMockTraffic(): TrafficSample {
  return {
    upBytesPerSec: 0,
    downBytesPerSec: 0,
    totalUpload: 0,
    totalDownload: 0,
  };
}

export function createInitialMockLogs(): string[] {
  return [
    "[12:00:01] INFO  lark::app — Portable config: C:\\Tools\\Lark\\config",
    "[12:00:01] INFO  lark::service — Connected to lark-service pipe",
    "[12:00:02] INFO  lark::core — Loaded 3 profiles, 3 app rules, 3 network rules",
  ];
}

export function createMockConnections(activeProfileName: string | null): EnrichedConnection[] {
  const now = new Date().toISOString();
  const chainName = activeProfileName ?? "Active";
  return [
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
      chains: ["PROXY", chainName],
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
      chains: ["PROXY", chainName],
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
      chains: ["PROXY", chainName],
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

export function createMockComponentsCheckReport(): ComponentsCheckReport {
  return {
    mihomo: {
      id: "mihomo",
      installedVersion: "1.19.34",
      geodbState: null,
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
      geodbState: null,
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
      installedVersion: null,
      geodbState: { kind: "installed", totalBytes: Math.round(12.4 * 1024 * 1024) },
      latestVersion: "latest",
      updateAvailable: true,
      assetName: "geoip.metadb + geosite.dat",
      assetSizeBytes: 13_000_000,
      downloadUrl: null,
      sha256Url: null,
      releaseUrl: null,
      error: null,
    },
  };
}

export function createMockUdpDiagnosticsReport(): UdpDiagnosticsReport {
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

export const MOCK_COMPONENT_UPDATE_RESULTS = {
  mihomo: {
    component: "mihomo",
    version: "1.19.36",
    reconnected: true,
  },
  proxifyre: {
    component: "proxifyre",
    version: "2.11.0",
    reconnected: true,
  },
  geodb: {
    component: "geodb",
    version: "latest",
    reconnected: true,
  },
} as const satisfies Record<ManagedComponentId, ComponentUpdateResult>;

export function detectMockImportProtocol(trimmed: string): string {
  const lower = trimmed.toLowerCase();
  if (lower.startsWith("vless://")) return "vless";
  if (lower.startsWith("hysteria2://") || lower.startsWith("hy2://")) {
    return "hysteria2";
  }
  if (trimmed.includes("[Interface]")) return "amneziawg";
  return "trojan";
}

export function serializeMockProfileYaml(p: Profile): string {
  return [
    `name: "${p.name}"`,
    `type: ${p.protocol}`,
    `server: ${p.server}`,
    `port: ${p.port}`,
    `udp: true`,
    `ip-version: ${p.supportsIpv6 ? "dual" : "ipv4"}`,
  ].join("\n");
}

export function applyMockProfileYaml(p: Profile, yaml: string): Profile {
  const nameMatch = yaml.match(/^name:\s*["']?(.+?)["']?$/m);
  const serverMatch = yaml.match(/^server:\s*(.+)$/m);
  const portMatch = yaml.match(/^port:\s*(\d+)$/m);
  return {
    ...p,
    name: nameMatch ? nameMatch[1].trim() : p.name,
    server: serverMatch ? serverMatch[1].trim() : p.server,
    port: portMatch ? Number(portMatch[1]) : p.port,
    updatedAt: new Date().toISOString(),
  };
}
