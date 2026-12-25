import { DEFAULT_STANDARD_PORT, DEFAULT_STRICT_PORT } from "./constants";
import type { AppSettings, RuntimeStatus, ServiceStatus, TrafficSample } from "./generated";

export const DEFAULT_STATUS: RuntimeStatus = {
  state: "disconnected",
  activeProfileId: null,
  activeProfileName: null,
  activeProtocol: null,
  mihomoVersion: null,
  mihomoRunning: false,
  interceptorActive: false,
  proxifyreVersion: null,
  serviceConnected: false,
  killSwitchActive: false,
  standardPort: DEFAULT_STANDARD_PORT,
  strictPort: DEFAULT_STRICT_PORT,
  portableDir: "",
  portableWritable: true,
  warnings: [],
  lastError: null,
};

export const DEFAULT_SETTINGS: AppSettings = {
  ruDirect: true,
  activeProfileId: null,
  standardPort: DEFAULT_STANDARD_PORT,
  strictPort: DEFAULT_STRICT_PORT,
  mihomoPath: null,
  proxifyreDir: null,
  ipv6Policy: "rejectWhenUnsupported",
  blockQuic: true,
  bindPhysicalInterface: true,
  protectedDns: false,
  minimizeToTray: true,
  autostart: false,
  theme: "system",
  logLevel: "info",
};

export const DEFAULT_TRAFFIC: TrafficSample = {
  upBytesPerSec: 0,
  downBytesPerSec: 0,
  totalUpload: 0,
  totalDownload: 0,
};

export function isSameServiceStatus(a: ServiceStatus | null, b: ServiceStatus | null): boolean {
  if (Object.is(a, b)) return true;
  if (!a || !b) return false;
  const keysA = Object.keys(a) as Array<keyof ServiceStatus>;
  const keysB = Object.keys(b) as Array<keyof ServiceStatus>;
  if (keysA.length !== keysB.length) return false;
  for (const key of keysA) {
    if (!Object.is(a[key], b[key])) return false;
  }
  return true;
}
