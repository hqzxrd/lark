import fs from "node:fs";
import path from "node:path";
import type { Locator } from "playwright-core";
import { assert, invokeTauriCommand, pollUntil, readMockServiceState, runStep, sleep } from "../lib/cli";
import { findIsolatedMihomoPid, snapshotHostState } from "../lib/harness";
import type { E2eContext } from "../lib/types";

interface ExpandedRuleRecord {
  id?: string;
  target?: { kind?: string; prefix?: string };
  killSwitch?: boolean;
  enabled?: boolean;
}

async function verifyRegularAppAndTransientShield(ctx: E2eContext): Promise<void> {
  const { page } = ctx;
  const mihomoPidBeforeAppChange = findIsolatedMihomoPid(ctx.tempRoot);
  const ksEventsBeforeAppChange = (readMockServiceState(ctx.mockSvcStatePath).ksEvents ?? []).length;

  const cmdVpnSwitch = page.getByRole("switch", {
    name: "VPN для E2E Cmd Rule",
  });
  await cmdVpnSwitch.click();
  await page.waitForFunction(
    () => {
      const sw = document.querySelector('button[aria-label="VPN для E2E Cmd Rule"]');
      return sw?.getAttribute("aria-checked") === "true" && !(sw as HTMLButtonElement).disabled;
    },
    undefined,
    { timeout: 10_000 },
  );

  const stdAppApplied = await pollUntil(() => {
    const content = fs.readFileSync(ctx.mihomoYamlPath, "utf8");
    return content.includes("vpn-app-standard") && content.includes("app:e2e-cmd-app");
  }, 8_000);
  assert(stdAppApplied, "mihomo.yaml missing vpn-app-standard for enabled regular app");
  assert(
    findIsolatedMihomoPid(ctx.tempRoot) === mihomoPidBeforeAppChange,
    "mihomo.exe was killed/respawned when enabling an app rule while connected!",
  );

  const newKsEvents = (readMockServiceState(ctx.mockSvcStatePath).ksEvents ?? []).slice(ksEventsBeforeAppChange);
  const sawTransientShield = newKsEvents.some(
    (ev) =>
      ev.blockActive === true &&
      ev.transientTargetsCount >= 1 &&
      (ev.transientPaths ?? []).some((p) => p.toLowerCase().endsWith("\\cmd.exe")),
  );
  const sawShieldRelease = newKsEvents.some((ev) => ev.blockActive === false && ev.transientTargetsCount === 0);
  assert(
    sawTransientShield && sawShieldRelease,
    `Expected transient WFP reload shield engage+release for non-KS app, got ksEvents=${JSON.stringify(newKsEvents)}`,
  );
}

async function verifyKillSwitchAndTcpOnly(ctx: E2eContext, cmdRow: Locator): Promise<void> {
  const { page } = ctx;
  const ksBtn = cmdRow.getByRole("button", { name: "Kill-Switch", exact: true });
  const tcpBtn = cmdRow.getByRole("button", { name: "TCP", exact: true });
  await ksBtn.click();
  await page.waitForFunction(
    () => {
      const sw = document.querySelector('button[aria-label="VPN для E2E Cmd Rule"]');
      return sw?.getAttribute("aria-checked") === "true" && !(sw as HTMLButtonElement).disabled;
    },
    undefined,
    { timeout: 10_000 },
  );
  await tcpBtn.click();

  const strictRuleApplied = await pollUntil(() => {
    const content = fs.readFileSync(ctx.mihomoYamlPath, "utf8");
    return (
      content.includes("vpn-app-strict") && content.includes("AND,((IN-USER,app:e2e-cmd-app),(NETWORK,UDP)),REJECT")
    );
  }, 8_000);

  if (!strictRuleApplied) {
    const dbgStatus = {
      status: await invokeTauriCommand<unknown>(page, "get_status"),
      rules: await invokeTauriCommand<unknown>(page, "list_app_rules"),
    };
    assert(false, `mihomo.yaml missing vpn-app-strict/tcp_only! dbg=${JSON.stringify(dbgStatus)}`);
  }
}

async function verifyDisconnectAndKillSwitchClear(ctx: E2eContext): Promise<void> {
  const { page } = ctx;
  await page
    .locator('nav[aria-label="Навигация"]')
    .getByRole("button", { name: /^Главная/ })
    .click();
  await page.getByText("Приложений: 1").waitFor({ state: "visible", timeout: 6_000 });
  await page.getByText("Kill-Switch", { exact: true }).waitFor({ state: "visible", timeout: 6_000 });

  await page.getByRole("button", { name: "Отключить VPN", exact: true }).click();
  await page.getByText("Отключено", { exact: true }).waitFor({ state: "visible", timeout: 10_000 });
  await page.waitForFunction(
    () => {
      const text = document.body.innerText;
      return text.includes("0 B/s") && text.includes("0 B");
    },
    undefined,
    { timeout: 5_000 },
  );
  await sleep(200);

  // Disable cmd rule while disconnected -> Kill-Switch WFP block & badge MUST clear
  await page
    .locator('nav[aria-label="Навигация"]')
    .getByRole("button", { name: /^Приложения/ })
    .click();
  await page.getByRole("switch", { name: "VPN для E2E Cmd Rule" }).click();

  await page
    .locator('nav[aria-label="Навигация"]')
    .getByRole("button", { name: /^Главная/ })
    .click();
  await page.getByText("Приложений: 0").waitFor({ state: "visible", timeout: 6_000 });
  await page.waitForFunction(() => !document.body.innerText.includes("Kill-Switch"), undefined, {
    timeout: 6_000,
  });

  await sleep(300);
  const tag = ctx.opts.expectModuleTab ? "local" : "base";
  await page.screenshot({
    path: path.join(ctx.opts.screenshotsDir, `e2e-${tag}-pass.png`),
  });
  await ctx.assertHealthyUi("Final disconnect & KS cleanup");
}

async function assertMergedIdeFolderRule(ctx: E2eContext): Promise<void> {
  const rulesAfterExpand = await invokeTauriCommand<ExpandedRuleRecord[]>(ctx.page, "list_app_rules");
  const mergedShell = rulesAfterExpand.find((r) => r.id === "e2e-ide-shell");
  const leftoverWorker = rulesAfterExpand.find((r) => r.id === "e2e-ide-worker");
  assert(
    mergedShell !== undefined &&
      mergedShell.target?.kind === "pathPrefix" &&
      (mergedShell.target?.prefix ?? "").toLowerCase() === ctx.syntheticIdeDir.toLowerCase() &&
      mergedShell.killSwitch === true &&
      mergedShell.enabled === true,
    `Folder expand did not produce expected PathPrefix rule: ${JSON.stringify(mergedShell)}`,
  );
  assert(leftoverWorker === undefined, "Duplicate child rule e2e-ide-worker was not absorbed during folder expand!");
}

async function cleanupIdeShellRule(ctx: E2eContext): Promise<void> {
  const ideVpnSwitch = ctx.page.getByRole("switch", {
    name: "VPN для E2E IDE Shell",
  });
  await ideVpnSwitch.click();
  await ctx.page.waitForFunction(
    () =>
      document.querySelector('button[aria-label="VPN для E2E IDE Shell"]')?.getAttribute("aria-checked") === "false",
    undefined,
    { timeout: 8_000 },
  );
  await pollUntil(() => readMockServiceState(ctx.mockSvcStatePath).wfpDynamicActive === false, 6_000);
  await ctx.assertHealthyUi("Folder expand & merge");
}

export async function runPerAppKillSwitchAndCleanupScenario(ctx: E2eContext): Promise<void> {
  const { page } = ctx;
  await runStep("Per-App + transient WFP shield + Kill-Switch + TCP-Only RPCs & disconnect cleanup", async () => {
    await page
      .locator('nav[aria-label="Навигация"]')
      .getByRole("button", { name: /^Приложения/ })
      .click();
    await page.waitForFunction(() => document.querySelectorAll('button[role="switch"]').length >= 3, undefined, {
      timeout: 10_000,
    });
    const cmdRow = page
      .locator("div", { hasText: "E2E Cmd Rule" })
      .filter({
        has: page.getByRole("button", { name: "Kill-Switch", exact: true }),
      })
      .last();
    await cmdRow.waitFor({ state: "visible", timeout: 8_000 });

    await verifyRegularAppAndTransientShield(ctx);
    await verifyKillSwitchAndTcpOnly(ctx, cmdRow);
    await verifyDisconnectAndKillSwitchClear(ctx);
  });
}

export async function runFolderScopeExpandMergeScenario(ctx: E2eContext): Promise<void> {
  const { page } = ctx;
  await runStep("Apps tab: sibling .exe detection (+1 .exe) & one-click folder expand/merge", async () => {
    await page
      .locator('nav[aria-label="Навигация"]')
      .getByRole("button", { name: /^Приложения/ })
      .click();
    await page.getByRole("heading", { name: "Приложения", exact: true }).waitFor({ state: "visible" });

    const ideRow = page
      .locator("div", { hasText: "E2E IDE Shell" })
      .filter({
        has: page.getByRole("button", { name: "Kill-Switch", exact: true }),
      })
      .last();
    await ideRow.waitFor({ state: "visible", timeout: 8_000 });
    await page.getByText("E2E IDE Worker", { exact: true }).waitFor({ state: "visible", timeout: 5_000 });

    await ideRow.getByRole("button", { name: "Kill-Switch", exact: true }).click();
    const expandBtn = ideRow.getByRole("button", {
      name: "+1 .exe",
      exact: true,
    });
    await expandBtn.waitFor({ state: "visible", timeout: 8_000 });

    await expandBtn.click();
    await page.getByText("E2E IDE Worker", { exact: true }).waitFor({ state: "hidden", timeout: 8_000 });

    await assertMergedIdeFolderRule(ctx);
    await cleanupIdeShellRule(ctx);
  });
}

export async function runPipeAndHostAuditScenario(ctx: E2eContext): Promise<void> {
  await runStep("Verify Named Pipe RPC log, mihomo.log (0 errors) & zero host side effects", async () => {
    const stateJson = readMockServiceState(ctx.mockSvcStatePath);
    const reqs: string[] = stateJson.recordedRequests ?? [];
    for (const expected of ["HealthCheck", "ApplyInterceptorConfig", "SetKillSwitchState", "StopInterceptor"]) {
      assert(
        reqs.includes(expected),
        `Expected Named Pipe RPC '${expected}' to be recorded, got: ${JSON.stringify(reqs)}`,
      );
    }
    assert(
      stateJson.wfpDynamicActive === false,
      "Expected wfpDynamicActive=false after disabling Kill-Switch while disconnected",
    );
    assert(stateJson.proxifyreRunning === false, "Expected proxifyreRunning=false after disconnect");

    assert(fs.existsSync(ctx.mihomoLogPath), `runtime/mihomo.log was not created at ${ctx.mihomoLogPath}`);
    const mihomoLog = fs.readFileSync(ctx.mihomoLogPath, "utf8");
    assert(mihomoLog.trim().length > 0, "runtime/mihomo.log is empty");
    for (const badPattern of ["level=error", "level=fatal", "listen err:", "Start DNS server error"]) {
      assert(
        !mihomoLog.includes(badPattern),
        `runtime/mihomo.log contains '${badPattern}':\n${mihomoLog.slice(0, 2000)}`,
      );
    }

    const hostAfter = snapshotHostState();
    assert(
      ctx.hostBefore.proxyEnable === hostAfter.proxyEnable && ctx.hostBefore.proxyServer === hostAfter.proxyServer,
      `Host Windows System Proxy was modified! Before=${JSON.stringify(ctx.hostBefore)} After=${JSON.stringify(hostAfter)}`,
    );
    assert(
      ctx.hostBefore.runLark === hostAfter.runLark,
      `Host Autostart registry was modified! Before=${ctx.hostBefore.runLark} After=${hostAfter.runLark}`,
    );
    assert(ctx.consoleErrors.length === 0, `Console error(s) captured during E2E: ${ctx.consoleErrors.join(" | ")}`);
  });
}
