import type { ChildProcess } from "node:child_process";
import type { Page } from "playwright-core";

export interface CliOptions {
  binary: string;
  serviceBinary: string;
  expectModuleTab: string | null;
  screenshotsDir: string;
  keepTemp: boolean;
}

export interface HostSnapshot {
  proxyEnable: string;
  proxyServer: string;
  runLark: string;
}

export interface UpstreamStats {
  proxiedConnections: number;
  proxiedBytes: number;
  targetsSeen: string[];
}

export interface MockKillSwitchEvent {
  blockActive: boolean;
  targetsCount: number;
  transientTargetsCount: number;
  transientPaths?: string[];
}

export interface MockServiceStateSnapshot {
  recordedRequests?: string[];
  ksEvents?: MockKillSwitchEvent[];
  wfpDynamicActive?: boolean;
  proxifyreRunning?: boolean;
}

export interface E2eContext {
  opts: CliOptions;
  page: Page;
  larkProc: ChildProcess;
  larkEnv: NodeJS.ProcessEnv;
  tempRoot: string;
  mihomoYamlPath: string;
  mihomoLogPath: string;
  mockSvcStatePath: string;
  syntheticIdeDir: string;
  echoPort: number;
  socksAPort: number;
  socksBPort: number;
  socksAStats: UpstreamStats;
  socksBStats: UpstreamStats;
  testStandardPort: number;
  testStrictPort: number;
  hostBefore: HostSnapshot;
  pageErrors: string[];
  consoleErrors: string[];
  assertHealthyUi: (context: string) => Promise<void>;
}
