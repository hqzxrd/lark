import { type ChildProcess, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { Browser, Page } from "playwright-core";
import { sleep } from "./cli";
import {
  buildSeedAppRules,
  buildSeedMockServiceState,
  buildSeedNetworkRules,
  buildSeedSettings,
  writeJsonSeed,
} from "./fixtures";
import type { HostSnapshot } from "./types";

function readRegValue(keyPath: string, valueName: string): string {
  const res = spawnSync(
    "powershell.exe",
    [
      "-NoProfile",
      "-Command",
      `(Get-ItemProperty -Path '${keyPath}' -Name '${valueName}' -ErrorAction SilentlyContinue).'${valueName}'`,
    ],
    { encoding: "utf8" },
  );
  return (res.stdout ?? "").trim();
}

export function snapshotHostState(): HostSnapshot {
  return {
    proxyEnable: readRegValue("HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", "ProxyEnable"),
    proxyServer: readRegValue("HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", "ProxyServer"),
    runLark: readRegValue("HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "Lark"),
  };
}

export async function waitForCdp(port: number, timeoutMs = 20_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`http://127.0.0.1:${port}/json/version`);
      if (res.ok) return;
    } catch {
      // Retry until WebView2 starts listening
    }
    await sleep(200);
  }
  throw new Error(`WebView2 CDP endpoint on 127.0.0.1:${port} did not become ready within ${timeoutMs}ms`);
}

export async function waitForLarkPage(browser: Browser, timeoutMs = 15_000): Promise<Page> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    for (const ctx of browser.contexts()) {
      for (const p of ctx.pages()) {
        const url = p.url();
        if (url && url !== "about:blank") {
          return p;
        }
      }
    }
    await sleep(150);
  }
  const fallback = browser.contexts()[0]?.pages()[0];
  if (fallback) return fallback;
  throw new Error("Could not find Lark main WebView2 page over CDP");
}

export function killProcessTree(childProcess: ChildProcess | null): void {
  if (!childProcess || childProcess.pid === undefined) return;
  try {
    spawnSync("taskkill.exe", ["/PID", String(childProcess.pid), "/T", "/F"], {
      stdio: "ignore",
    });
  } catch {
    try {
      childProcess.kill("SIGKILL");
    } catch {
      // Ignore secondary kill failure
    }
  }
}

export function findIsolatedMihomoPid(tempRoot: string): number | null {
  const escaped = tempRoot.replace(/'/g, "''");
  const res = spawnSync(
    "powershell.exe",
    [
      "-NoProfile",
      "-Command",
      `$p = Get-CimInstance Win32_Process -Filter "Name='mihomo.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -and $_.CommandLine.IndexOf('${escaped}', [System.StringComparison]::OrdinalIgnoreCase) -ge 0 } | Select-Object -First 1 -ExpandProperty ProcessId; if ($p) { Write-Output $p }`,
    ],
    { encoding: "utf8" },
  );
  const raw = (res.stdout ?? "").trim();
  const parsed = Number(raw);
  return Number.isInteger(parsed) && parsed > 0 ? parsed : null;
}

export interface IsolatedWorkspace {
  tempRoot: string;
  configDir: string;
  runtimeDir: string;
  webviewDataDir: string;
  mockSvcStatePath: string;
  mihomoYamlPath: string;
  mihomoLogPath: string;
  syntheticIdeDir: string;
  syntheticIdeExe: string;
  syntheticIdeWorkerExe: string;
}

export function createIsolatedWorkspace(repoBinDir: string, screenshotsDir: string): IsolatedWorkspace {
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "lark-e2e-"));
  const configDir = path.join(tempRoot, "config");
  const profilesDir = path.join(configDir, "profiles");
  const runtimeDir = path.join(tempRoot, "runtime");
  const binDir = path.join(tempRoot, "bin");
  const webviewDataDir = path.join(tempRoot, "webview2-data");
  fs.mkdirSync(profilesDir, { recursive: true });
  fs.mkdirSync(runtimeDir, { recursive: true });
  fs.mkdirSync(webviewDataDir, { recursive: true });
  fs.mkdirSync(screenshotsDir, { recursive: true });
  fs.symlinkSync(repoBinDir, binDir, "junction");

  // Create a synthetic multi-executable app folder to verify UI folder-scope detection (+1 .exe)
  // and one-click ExactPath -> PathPrefix expansion + duplicate child rule merge.
  const syntheticIdeDir = path.join(tempRoot, "MyTestIDE");
  const syntheticIdeExe = path.join(syntheticIdeDir, "MyTestIDE.exe");
  const syntheticIdeWorkerDir = path.join(syntheticIdeDir, "resources", "bin");
  const syntheticIdeWorkerExe = path.join(syntheticIdeWorkerDir, "worker.exe");
  fs.mkdirSync(syntheticIdeWorkerDir, { recursive: true });
  fs.writeFileSync(syntheticIdeExe, "MZ-DUMMY-IDE-SHELL");
  fs.writeFileSync(syntheticIdeWorkerExe, "MZ-DUMMY-IDE-WORKER");

  return {
    tempRoot,
    configDir,
    runtimeDir,
    webviewDataDir,
    mockSvcStatePath: path.join(tempRoot, "mock-service-state.json"),
    mihomoYamlPath: path.join(runtimeDir, "mihomo.yaml"),
    mihomoLogPath: path.join(runtimeDir, "mihomo.log"),
    syntheticIdeDir,
    syntheticIdeExe,
    syntheticIdeWorkerExe,
  };
}

export function seedIsolatedConfigFiles(
  workspace: IsolatedWorkspace,
  testStandardPort: number,
  testStrictPort: number,
): void {
  writeJsonSeed(workspace.configDir, "settings.json", buildSeedSettings(testStandardPort, testStrictPort));
  writeJsonSeed(
    workspace.configDir,
    "apps.json",
    buildSeedAppRules(workspace.syntheticIdeExe, workspace.syntheticIdeWorkerExe),
  );
  writeJsonSeed(workspace.configDir, "rules.json", buildSeedNetworkRules());
  fs.writeFileSync(workspace.mockSvcStatePath, JSON.stringify(buildSeedMockServiceState(), null, 2));
}
