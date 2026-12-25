export type Ipv6Policy = "rejectWhenUnsupported" | "enable" | "forceReject";
export type ThemeMode = "system" | "dark" | "light";

export interface AppSettings {
  ruDirect: boolean;
  activeProfileId: string | null;
  standardPort: number;
  strictPort: number;
  mihomoPath: string | null;
  proxifyreDir: string | null;
  ipv6Policy: Ipv6Policy;
  blockQuic: boolean;
  bindPhysicalInterface: boolean;
  protectedDns: boolean;
  minimizeToTray: boolean;
  autostart: boolean;
  theme: ThemeMode;
  logLevel: string;
}

export interface Profile {
  id: string;
  name: string;
  protocol: string;
  server: string;
  port: number;
  supportsIpv6: boolean;
  sourceFormat: string | null;
  subscriptionUrl: string | null;
  latencyMs: number | null;
  extraFields: Record<string, unknown>;
  updatedAt: string;
}

export type AppTarget =
  | { kind: "exactPath"; path: string }
  | { kind: "pathPrefix"; prefix: string }
  | { kind: "wildcardPattern"; pattern: string }
  | {
      kind: "msixPackageFamily";
      packageFamilyName: string;
      extraDataPrefixes: string[];
    };

export interface AppRule {
  id: string;
  displayName: string;
  target: AppTarget;
  enabled: boolean;
  killSwitch: boolean;
  killSwitchPersistent: boolean;
  tcpOnly: boolean;
  pinned: boolean;
  iconDataUrl: string | null;
}

export interface RunningProcessInfo {
  pid: number;
  name: string;
  displayName: string;
  executablePath: string;
  suggestedTarget: AppTarget;
  packageFamilyName: string | null;
  iconDataUrl: string | null;
  hasActiveSockets: boolean;
  isElevatedOrProtected: boolean;
}

export interface AppFolderScopeInfo {
  appId: string;
  folderPath: string;
  totalExecutables: number;
  siblingExecutables: string[];
}

export type RuleMatchType =
  | "domain"
  | "domainSuffix"
  | "domainKeyword"
  | "ipCidr"
  | "ipCidr6";

export type RuleAction = "direct" | "proxy" | "block";

export interface NetworkRule {
  id: string;
  matchType: RuleMatchType;
  value: string;
  action: RuleAction;
  enabled: boolean;
  comment: string | null;
}

export interface EnrichedConnection {
  id: string;
  appId: string | null;
  appName: string;
  appIcon: string | null;
  sourceProcess: string;
  host: string;
  sniffHost: string | null;
  destinationIp: string;
  destinationPort: string;
  network: string;
  inboundName: string;
  rule: string;
  chains: string[];
  upload: number;
  download: number;
  start: string;
}

export interface TrafficSample {
  upBytesPerSec: number;
  downBytesPerSec: number;
  totalUpload: number;
  totalDownload: number;
}

export type ConnectionState =
  | "disconnected"
  | "connecting"
  | "connected"
  | "degraded"
  | "error";

export type HealthSeverity = "ok" | "warn" | "error";

export interface HealthWarning {
  code: string;
  title: string;
  detail: string;
  severity: HealthSeverity;
}

export interface RuntimeStatus {
  state: ConnectionState;
  activeProfileId: string | null;
  activeProfileName: string | null;
  activeProtocol: string | null;
  mihomoVersion: string | null;
  mihomoRunning: boolean;
  interceptorActive: boolean;
  proxifyreVersion: string | null;
  serviceConnected: boolean;
  killSwitchActive: boolean;
  standardPort: number;
  strictPort: number;
  portableDir: string;
  portableWritable: boolean;
  warnings: HealthWarning[];
  lastError: string | null;
}

export interface ServiceStatus {
  installed: boolean;
  running: boolean;
  pipeConnected: boolean;
  proxifyreInstalled: boolean;
  proxifyreRunning: boolean;
  proxifyreVersion: string | null;
  proxifyreStartType: string | null;
  ndisrdRunning: boolean;
  wfpDynamicActive: boolean;
  activeNrptCount: number;
  firewallProfileDisabled?: boolean;
}

export interface UdpDiagnosticsReport {
  socksReachable: boolean;
  mtu1200Ok: boolean;
  mtu1350Ok: boolean;
  mtu1400Ok: boolean;
  natType: string;
  mappedAddress: string | null;
  notes: string[];
}

export interface ComponentVersionInfo {
  id: "mihomo" | "proxifyre" | "geodb" | string;
  installedVersion: string | null;
  latestVersion: string | null;
  updateAvailable: boolean;
  assetName: string | null;
  assetSizeBytes: number | null;
  downloadUrl: string | null;
  sha256Url: string | null;
  releaseUrl: string | null;
  error: string | null;
}

export interface ComponentsCheckReport {
  mihomo: ComponentVersionInfo;
  proxifyre: ComponentVersionInfo;
  geodb: ComponentVersionInfo;
}

export interface ComponentProgressEvent {
  component: "mihomo" | "proxifyre" | "geodb" | string;
  stage: "checking" | "downloading" | "verifying" | "installing" | "reconnecting" | "done" | string;
  message: string;
  downloadedBytes: number;
  totalBytes: number | null;
}

export interface ComponentUpdateResult {
  component: string;
  version: string;
  message: string;
}

export interface ApiError {
  code: string;
  message: string;
}
