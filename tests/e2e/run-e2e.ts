import { type ChildProcess, spawn } from "node:child_process";
import fs from "node:fs";
import type http from "node:http";
import type net from "node:net";
import path from "node:path";
import { type Browser, chromium, type Page } from "playwright-core";
import { assert, parseArgs, runStep, sleep } from "./lib/cli";
import {
  createIsolatedWorkspace,
  type IsolatedWorkspace,
  killProcessTree,
  seedIsolatedConfigFiles,
  snapshotHostState,
  waitForCdp,
  waitForLarkPage,
} from "./lib/harness";
import { getFreePort, startLocalEchoServer, startLocalSocks5Upstream } from "./lib/network-mocks";
import type { CliOptions, E2eContext, HostSnapshot, UpstreamStats } from "./lib/types";
import {
  runFolderScopeExpandMergeScenario,
  runPerAppKillSwitchAndCleanupScenario,
  runPipeAndHostAuditScenario,
} from "./scenarios/per-app-and-audit-scenarios";
import {
  runLiveConnectSwitchAndConnectionsScenario,
  runPortConflictScenario,
} from "./scenarios/tunnel-traffic-scenarios";
import {
  runAppsScanAndMsixScenario,
  runRulesCrudScenario,
  runServersImportEditDeleteScenario,
  runSettingsTabsScenario,
  runSingleInstanceScenario,
} from "./scenarios/ui-crud-scenarios";

interface RuntimeHandles {
  echoServer: http.Server | null;
  socksServerA: net.Server | null;
  socksServerB: net.Server | null;
  serviceProc: ChildProcess | null;
  larkProc: ChildProcess | null;
  browser: Browser | null;
  activePage: Page | null;
}

interface MockServersInfo {
  echoPort: number;
  socksAPort: number;
  socksBPort: number;
  socksAStats: UpstreamStats;
  socksBStats: UpstreamStats;
}

function createHealthyUiAsserter(page: Page, pageErrors: string[]): (context: string) => Promise<void> {
  return async (context: string) => {
    assert(pageErrors.length === 0, `Uncaught pageerror(s) during ${context}: ${pageErrors.join(" | ")}`);
    const bodyText = (await page.locator("#root").innerText()).trim();
    assert(bodyText.length > 20, `Blank/crashed UI detected during ${context} (root text length=${bodyText.length})`);
    assert(
      !bodyText.includes("Ошибка интерфейса") && !bodyText.includes("Ошибка на вкладке"),
      `ErrorBoundary triggered during ${context}`,
    );
  };
}

async function startLocalMockServers(handles: RuntimeHandles): Promise<MockServersInfo> {
  const echo = await startLocalEchoServer();
  handles.echoServer = echo.server;
  const socksA = await startLocalSocks5Upstream(echo.port);
  handles.socksServerA = socksA.server;
  const socksB = await startLocalSocks5Upstream(echo.port);
  handles.socksServerB = socksB.server;
  return {
    echoPort: echo.port,
    socksAPort: socksA.port,
    socksBPort: socksB.port,
    socksAStats: socksA.stats,
    socksBStats: socksB.stats,
  };
}

async function launchLarkAndConnectCdp(params: {
  opts: CliOptions;
  workspace: IsolatedWorkspace;
  larkEnv: NodeJS.ProcessEnv;
  cdpPort: number;
  handles: RuntimeHandles;
  pageErrors: string[];
  consoleErrors: string[];
}): Promise<void> {
  const { opts, workspace, larkEnv, cdpPort, handles, pageErrors, consoleErrors } = params;
  await runStep("Launch real lark.exe & connect WebView2 CDP", async () => {
    handles.larkProc = spawn(opts.binary, [], {
      cwd: workspace.tempRoot,
      env: larkEnv,
      stdio: ["ignore", "pipe", "pipe"],
    });
    await waitForCdp(cdpPort, 20_000);
    handles.browser = await chromium.connectOverCDP(`http://127.0.0.1:${cdpPort}`);
    const page = await waitForLarkPage(handles.browser, 15_000);
    handles.activePage = page;
    page.setDefaultTimeout(15_000);

    page.on("pageerror", (err) => {
      pageErrors.push(err.message);
    });
    page.on("console", (msg) => {
      if (msg.type() === "error") {
        consoleErrors.push(msg.text());
      }
    });

    await page.getByRole("button", { name: "Подключить VPN" }).waitFor({
      state: "visible",
      timeout: 15_000,
    });
  });
}

function buildE2eContext(params: {
  opts: CliOptions;
  handles: RuntimeHandles;
  workspace: IsolatedWorkspace;
  larkEnv: NodeJS.ProcessEnv;
  servers: MockServersInfo;
  testStandardPort: number;
  testStrictPort: number;
  hostBefore: HostSnapshot;
  pageErrors: string[];
  consoleErrors: string[];
}): E2eContext {
  const {
    opts,
    handles,
    workspace,
    larkEnv,
    servers,
    testStandardPort,
    testStrictPort,
    hostBefore,
    pageErrors,
    consoleErrors,
  } = params;
  assert(handles.activePage !== null && handles.larkProc !== null, "Lark process/page failed to initialize");
  return {
    opts,
    page: handles.activePage,
    larkProc: handles.larkProc,
    larkEnv,
    tempRoot: workspace.tempRoot,
    mihomoYamlPath: workspace.mihomoYamlPath,
    mihomoLogPath: workspace.mihomoLogPath,
    mockSvcStatePath: workspace.mockSvcStatePath,
    syntheticIdeDir: workspace.syntheticIdeDir,
    ...servers,
    testStandardPort,
    testStrictPort,
    hostBefore,
    pageErrors,
    consoleErrors,
    assertHealthyUi: createHealthyUiAsserter(handles.activePage, pageErrors),
  };
}

async function cleanupRuntime(handles: RuntimeHandles, tempRoot: string, keepTemp: boolean): Promise<void> {
  if (handles.browser) {
    await handles.browser.close().catch(() => {});
  }
  killProcessTree(handles.larkProc);
  killProcessTree(handles.serviceProc);
  if (handles.socksServerA) handles.socksServerA.close();
  if (handles.socksServerB) handles.socksServerB.close();
  if (handles.echoServer) handles.echoServer.close();
  await sleep(300);
  if (!keepTemp) {
    try {
      fs.rmSync(tempRoot, { recursive: true, force: true });
    } catch {
      // Ignore cleanup lock failure
    }
  }
}

async function main(): Promise<void> {
  const opts = parseArgs(process.argv.slice(2));
  assert(fs.existsSync(opts.binary), `Lark binary not found: ${opts.binary}`);
  assert(fs.existsSync(opts.serviceBinary), `lark-service binary not found: ${opts.serviceBinary}`);
  const repoBinDir = path.resolve(process.cwd(), "bin");
  assert(fs.existsSync(path.join(repoBinDir, "mihomo.exe")), `mihomo.exe not found in ${repoBinDir}`);

  const variantLabel = opts.expectModuleTab ? `local-modules (${opts.expectModuleTab})` : "base";
  console.log(`\n=== Lark Automated Live E2E Verification ===`);
  console.log(`Binary:         ${opts.binary}`);
  console.log(`Service binary: ${opts.serviceBinary}`);
  console.log(`Variant:        ${variantLabel}\n`);

  const hostBefore = snapshotHostState();
  const workspace = createIsolatedWorkspace(repoBinDir, opts.screenshotsDir);
  const [cdpPort, testStandardPort, testStrictPort] = await Promise.all([getFreePort(), getFreePort(), getFreePort()]);
  const uniqueTag = `${process.pid}-${Date.now()}`;
  const testPipeName = `\\\\.\\pipe\\lark-test-e2e-${uniqueTag}`;
  const testMutexName = `Local\\LarkE2EMutex_${uniqueTag}`;

  const handles: RuntimeHandles = {
    echoServer: null,
    socksServerA: null,
    socksServerB: null,
    serviceProc: null,
    larkProc: null,
    browser: null,
    activePage: null,
  };
  const pageErrors: string[] = [];
  const consoleErrors: string[] = [];

  try {
    const servers = await startLocalMockServers(handles);
    seedIsolatedConfigFiles(workspace, testStandardPort, testStrictPort);

    handles.serviceProc = spawn(
      opts.serviceBinary,
      ["--test-pipe", testPipeName, "--test-state", workspace.mockSvcStatePath, "--caller-exe", opts.binary],
      { stdio: ["ignore", "pipe", "pipe"] },
    );
    await sleep(400);
    assert(
      handles.serviceProc.exitCode === null,
      `Test service pipe process exited prematurely (code=${handles.serviceProc.exitCode})`,
    );

    const larkEnv: NodeJS.ProcessEnv = {
      ...process.env,
      LARK_PORTABLE_DIR: workspace.tempRoot,
      LARK_SINGLE_INSTANCE_MUTEX: testMutexName,
      LARK_ISOLATED_TEST_MODE: "1",
      LARK_TEST_PIPE: testPipeName,
      LARK_TEST_SERVICE_STATE: workspace.mockSvcStatePath,
      LARK_TEST_DELAY_URL: `http://e2e-proxy.lark.test:${servers.echoPort}/generate_204`,
      WEBVIEW2_USER_DATA_FOLDER: workspace.webviewDataDir,
      WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${cdpPort}`,
    };

    await launchLarkAndConnectCdp({
      opts,
      workspace,
      larkEnv,
      cdpPort,
      handles,
      pageErrors,
      consoleErrors,
    });

    const ctx = buildE2eContext({
      opts,
      handles,
      workspace,
      larkEnv,
      servers,
      testStandardPort,
      testStrictPort,
      hostBefore,
      pageErrors,
      consoleErrors,
    });

    await runSingleInstanceScenario(ctx);
    await runServersImportEditDeleteScenario(ctx);
    await runAppsScanAndMsixScenario(ctx);
    await runRulesCrudScenario(ctx);
    await runSettingsTabsScenario(ctx);
    await runPortConflictScenario(ctx);
    await runLiveConnectSwitchAndConnectionsScenario(ctx);
    await runPerAppKillSwitchAndCleanupScenario(ctx);
    await runFolderScopeExpandMergeScenario(ctx);
    await runPipeAndHostAuditScenario(ctx);

    console.log(
      `\nALL 11 E2E SCENARIOS PASSED (${opts.expectModuleTab ? "local-modules" : "base"}) — A:${servers.socksAStats.proxiedConnections} reqs, B:${servers.socksBStats.proxiedConnections} reqs, 0 mihomo errors, 0 host mutations!\n`,
    );
  } catch (err) {
    if (handles.activePage) {
      try {
        const failPath = path.join(opts.screenshotsDir, `e2e-${opts.expectModuleTab ? "local" : "base"}-FAIL.png`);
        await handles.activePage.screenshot({ path: failPath });
        console.error(`Failure screenshot saved: ${failPath}`);
      } catch {
        // Ignore screenshot write failure on crashed WebView2
      }
    }
    throw err;
  } finally {
    await cleanupRuntime(handles, workspace.tempRoot, opts.keepTemp);
  }
}

main().catch((err) => {
  console.error("\nE2E FAILED:", err instanceof Error ? err.message : err);
  process.exit(1);
});
