import fs from "node:fs";
import net from "node:net";
import { assert, invokeTauriCommand, pollUntil, readMockServiceState, runStep, sleep } from "../lib/cli";
import { findIsolatedMihomoPid } from "../lib/harness";
import { httpGetViaProxy } from "../lib/network-mocks";
import type { E2eContext } from "../lib/types";

function isEchoPayloadOk(rawBody: string): boolean {
  const parsed: unknown = JSON.parse(rawBody);
  return typeof parsed === "object" && parsed !== null && "ok" in parsed && parsed.ok === true;
}

export async function runPortConflictScenario(ctx: E2eContext): Promise<void> {
  const { page } = ctx;
  await runStep("Dashboard: port conflict detection & clean recovery", async () => {
    const blocker = net.createServer();
    await new Promise<void>((res, rej) => {
      blocker.once("error", rej);
      blocker.listen(ctx.testStandardPort, "127.0.0.1", () => res());
    });
    try {
      await page.getByRole("button", { name: "Подключить VPN", exact: true }).click();
      await page.getByText("Ошибка", { exact: true }).first().waitFor({ state: "visible", timeout: 8_000 });
      await page
        .getByText(/уже занят/i)
        .first()
        .waitFor({ state: "visible", timeout: 5_000 });
    } finally {
      await new Promise<void>((res) => blocker.close(() => res()));
    }
    await ctx.assertHealthyUi("Port conflict check");
  });
}

async function verifyProxyAndBlockRules(ctx: E2eContext): Promise<void> {
  const resStd = await httpGetViaProxy(ctx.testStandardPort, `http://e2e-proxy.lark.test:${ctx.echoPort}/echo`);
  assert(resStd.statusCode === 200, `Standard port returned ${resStd.statusCode} (expected 200)`);
  assert(isEchoPayloadOk(resStd.body), "Invalid echo payload on Standard port");

  const resStrict = await httpGetViaProxy(ctx.testStrictPort, `http://e2e-proxy.lark.test:${ctx.echoPort}/echo`);
  assert(resStrict.statusCode === 200, `Strict port returned ${resStrict.statusCode} (expected 200)`);

  let blockedOk = false;
  try {
    const resBlocked = await httpGetViaProxy(
      ctx.testStandardPort,
      `http://e2e-blocked.lark.test:${ctx.echoPort}/echo`,
      4_000,
    );
    blockedOk = resBlocked.statusCode >= 400;
  } catch {
    blockedOk = true; // TCP reset/close on REJECT
  }
  assert(blockedOk, "BLOCK rule failed to reject e2e-blocked.lark.test!");

  for (let i = 0; i < 3; i++) {
    const r = await httpGetViaProxy(ctx.testStandardPort, `http://e2e-proxy.lark.test:${ctx.echoPort}/echo?n=${i}`);
    assert(r.statusCode === 200, `Burst ${i} failed (${r.statusCode})`);
  }
  assert(
    ctx.socksAStats.proxiedConnections >= 5 && ctx.socksAStats.proxiedBytes > 100_000,
    `Upstream-A stats too low: ${JSON.stringify(ctx.socksAStats)}`,
  );

  await ctx.page.waitForFunction(() => /\d+(\.\d+)?\s*(KB|КБ|MB|МБ)/i.test(document.body.innerText), undefined, {
    timeout: 6_000,
  });
}

function verifyGeneratedMihomoYaml(mihomoYamlPath: string): void {
  const yaml1 = fs.readFileSync(mihomoYamlPath, "utf8");
  assert(yaml1.includes("unified-delay: true"), "mihomo.yaml missing unified-delay: true");
  assert(yaml1.includes("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"), "mihomo.yaml missing QUIC reject rule");
  assert(yaml1.includes("GEOIP,RU,DIRECT,no-resolve"), "mihomo.yaml missing GEOIP,RU,DIRECT,no-resolve");
  assert(
    yaml1.includes("dns:") &&
      yaml1.includes("enhanced-mode: normal") &&
      yaml1.includes("respect-rules: true") &&
      yaml1.includes("tls://1.1.1.1") &&
      yaml1.includes("https://1.1.1.1/dns-query") &&
      yaml1.includes("https://common.dot.dns.yandex.net/dns-query"),
    "mihomo.yaml missing encrypted DoH/DoT dns: section",
  );
  assert(
    !yaml1.includes("listen: 127.0.0.1:53"),
    "mihomo.yaml unexpectedly bound DNS port 53 while protectedDns=false",
  );
  assert(!yaml1.includes("- 77.88.8.8"), "mihomo.yaml still contains plaintext 77.88.8.8 DNS server");
}

async function verifyLiveRuDirectToggle(ctx: E2eContext): Promise<void> {
  const { page } = ctx;
  const ruSwitch = page.getByRole("switch", { name: "RU Direct", exact: true });
  await ruSwitch.click();
  await page.waitForFunction(
    () => document.querySelector('button[aria-label="RU Direct"]')?.getAttribute("aria-checked") === "false",
    undefined,
    { timeout: 8_000 },
  );
  const removedRu = await pollUntil(
    () => !fs.readFileSync(ctx.mihomoYamlPath, "utf8").includes("GEOIP,RU,DIRECT,no-resolve"),
    6_000,
  );
  assert(removedRu, "mihomo.yaml did not remove RU Direct after live toggle");

  await ruSwitch.click();
  await pollUntil(() => fs.readFileSync(ctx.mihomoYamlPath, "utf8").includes("GEOIP,RU,DIRECT,no-resolve"), 6_000);
}

async function verifyLiveProfileSwitchAndConnections(
  ctx: E2eContext,
  mihomoPidBeforeHotReload: number,
  applyCountBeforeHotReload: number,
): Promise<void> {
  const { page } = ctx;
  await page
    .locator('nav[aria-label="Навигация"]')
    .getByRole("button", { name: /^Серверы/ })
    .click();
  await page.locator('[role="button"]', { hasText: "Upstream-B" }).first().click();

  const switchedToB = await pollUntil(async () => {
    const st = await invokeTauriCommand<Record<string, unknown>>(page, "get_status");
    return st.state === "connected" && st.activeProfileName === "Upstream-B";
  }, 8_000);
  assert(switchedToB, "Timed out waiting for live hot-reload switch to Upstream-B");

  // Verify zero-downtime hot-reload: same mihomo PID and zero extra ProxiFyre restarts
  const mihomoPidAfterHotReload = findIsolatedMihomoPid(ctx.tempRoot);
  assert(
    mihomoPidAfterHotReload === mihomoPidBeforeHotReload,
    `mihomo.exe was killed/respawned during live hot-reload! before=${mihomoPidBeforeHotReload}, after=${mihomoPidAfterHotReload}`,
  );
  const applyCountAfterHotReload = (readMockServiceState(ctx.mockSvcStatePath).recordedRequests ?? []).filter(
    (r) => r === "ApplyInterceptorConfig",
  ).length;
  assert(
    applyCountAfterHotReload === applyCountBeforeHotReload,
    `ProxiFyre ApplyInterceptorConfig ran during RU toggle / server switch! before=${applyCountBeforeHotReload}, after=${applyCountAfterHotReload}`,
  );

  const resB = await httpGetViaProxy(ctx.testStandardPort, `http://e2e-proxy.lark.test:${ctx.echoPort}/echo?via=B`);
  assert(resB.statusCode === 200, `Request after switch to Upstream-B failed (${resB.statusCode})`);
  assert(
    ctx.socksBStats.proxiedConnections >= 1,
    `Upstream-B received 0 connections after live switch! stats=${JSON.stringify(ctx.socksBStats)}`,
  );

  await page.getByRole("button", { name: "Тест пинга", exact: true }).click();
  await page.waitForFunction(
    () => {
      const m = document.body.innerText.match(/(\d+)\s*ms/i);
      return m !== null && Number(m[1]) < 1500;
    },
    undefined,
    { timeout: 10_000 },
  );

  const slowReqPromise = httpGetViaProxy(
    ctx.testStandardPort,
    `http://e2e-proxy.lark.test:${ctx.echoPort}/slow-stream`,
    10_000,
  ).catch(() => null);
  try {
    await sleep(300);
    await page
      .locator('nav[aria-label="Навигация"]')
      .getByRole("button", { name: /^Соединения/ })
      .click();
    await page.getByText("e2e-proxy.lark.test").first().waitFor({ state: "visible", timeout: 6_000 });
    await page.getByRole("button", { name: "Закрыть все", exact: true }).click();
    await ctx.assertHealthyUi("Connections tab");
  } finally {
    await slowReqPromise;
  }
}

export async function runLiveConnectSwitchAndConnectionsScenario(ctx: E2eContext): Promise<void> {
  const { page } = ctx;
  await runStep("Dashboard: live mihomo connect, auth-free proxy, BLOCK rule, A->B switch & ping", async () => {
    await page.getByRole("button", { name: "Подключить VPN", exact: true }).click();
    await page.getByText("Подключено", { exact: true }).waitFor({ state: "visible", timeout: 15_000 });

    await verifyProxyAndBlockRules(ctx);
    verifyGeneratedMihomoYaml(ctx.mihomoYamlPath);

    const mihomoPidBeforeHotReload = findIsolatedMihomoPid(ctx.tempRoot);
    assert(mihomoPidBeforeHotReload !== null, "Could not locate isolated mihomo.exe PID after Connect");
    const applyCountBeforeHotReload = (readMockServiceState(ctx.mockSvcStatePath).recordedRequests ?? []).filter(
      (r) => r === "ApplyInterceptorConfig",
    ).length;

    // Verify automatic background ping populates live latency on Dashboard
    await page.waitForFunction(
      () => {
        const m = document.body.innerText.match(/(\d+)\s*ms/i);
        return m !== null && Number(m[1]) < 1500;
      },
      undefined,
      { timeout: 8_000 },
    );

    await verifyLiveRuDirectToggle(ctx);
    await verifyLiveProfileSwitchAndConnections(ctx, mihomoPidBeforeHotReload, applyCountBeforeHotReload);
  });
}
