import fs from "node:fs";
import path from "node:path";

export function buildSeedSettings(testStandardPort: number, testStrictPort: number): Record<string, unknown> {
  return {
    activeProfileId: null,
    standardPort: testStandardPort,
    strictPort: testStrictPort,
    ruDirect: true,
    ipv6Policy: "rejectWhenUnsupported",
    blockQuic: true,
    autostart: false,
    minimizeToTray: false,
    theme: "dark",
    logLevel: "info",
    mihomoPath: null,
    proxifyreDir: null,
  };
}

export function buildSeedAppRules(
  syntheticIdeExe: string,
  syntheticIdeWorkerExe: string,
): Array<Record<string, unknown>> {
  return [
    {
      id: "e2e-msix-regression",
      displayName: "E2E MSIX Regression Check",
      target: {
        kind: "msixPackageFamily",
        packageFamilyName: "Microsoft.WindowsNotepad_8wekyb3d8bbwe",
      },
      enabled: false,
      killSwitch: false,
      killSwitchPersistent: false,
      tcpOnly: false,
      pinned: true,
      iconDataUrl: null,
    },
    {
      id: "e2e-cmd-app",
      displayName: "E2E Cmd Rule",
      target: {
        kind: "exactPath",
        path: "C:\\Windows\\System32\\cmd.exe",
      },
      enabled: false,
      killSwitch: false,
      killSwitchPersistent: false,
      tcpOnly: false,
      pinned: true,
      iconDataUrl: null,
    },
    {
      id: "e2e-ide-shell",
      displayName: "E2E IDE Shell",
      target: {
        kind: "exactPath",
        path: syntheticIdeExe,
      },
      enabled: false,
      killSwitch: false,
      killSwitchPersistent: false,
      tcpOnly: false,
      pinned: true,
      iconDataUrl: null,
    },
    {
      id: "e2e-ide-worker",
      displayName: "E2E IDE Worker",
      target: {
        kind: "exactPath",
        path: syntheticIdeWorkerExe,
      },
      enabled: false,
      killSwitch: false,
      killSwitchPersistent: false,
      tcpOnly: false,
      pinned: true,
      iconDataUrl: null,
    },
  ];
}

export function buildSeedNetworkRules(): Array<Record<string, unknown>> {
  return [
    {
      id: "e2e-route-proxy",
      matchType: "domain",
      value: "e2e-proxy.lark.test",
      action: "proxy",
      enabled: true,
      comment: "E2E loopback upstream verification",
    },
    {
      id: "e2e-route-block",
      matchType: "domain",
      value: "e2e-blocked.lark.test",
      action: "block",
      enabled: true,
      comment: "E2E reject rule verification",
    },
  ];
}

export function buildSeedMockServiceState(): Record<string, unknown> {
  return {
    installed: true,
    running: true,
    proxifyreInstalled: true,
    proxifyreRunning: false,
    proxifyreVersion: "2.9.0",
    proxifyreStartType: "Manual",
    ndisrdRunning: true,
    wfpDynamicActive: false,
    activeNrptCount: 0,
    udpOffloadDisabled: false,
    recordedRequests: [],
  };
}

export function writeJsonSeed(dir: string, fileName: string, value: unknown): void {
  fs.writeFileSync(path.join(dir, fileName), JSON.stringify(value, null, 2));
}
