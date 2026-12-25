import { spawn } from "node:child_process";
import { assert, invokeTauriCommand, runStep, sleep } from "../lib/cli";
import { killProcessTree } from "../lib/harness";
import type { E2eContext } from "../lib/types";

export async function runSingleInstanceScenario(ctx: E2eContext): Promise<void> {
  await runStep("Verify single-instance blocks duplicate lark.exe", async () => {
    const second = spawn(ctx.opts.binary, [], {
      cwd: ctx.tempRoot,
      env: {
        ...ctx.larkEnv,
        WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: "",
      },
      stdio: "ignore",
    });
    const exitCode = await new Promise<number | null>((resolve, reject) => {
      const timer = setTimeout(() => {
        killProcessTree(second);
        reject(new Error("Duplicate lark.exe did NOT exit within 4s"));
      }, 4_000);
      second.on("exit", (code) => {
        clearTimeout(timer);
        resolve(code);
      });
    });
    assert(exitCode === 0, `Duplicate lark.exe exited with code ${exitCode}`);
    assert(ctx.larkProc.exitCode === null, "Primary lark.exe died unexpectedly");
  });
}

export async function runServersImportEditDeleteScenario(ctx: E2eContext): Promise<void> {
  const { page } = ctx;
  await runStep("Servers tab: import 2 upstreams + VLESS Reality, edit YAML, delete", async () => {
    await page
      .locator('nav[aria-label="Навигация"]')
      .getByRole("button", { name: /^Серверы/ })
      .click();
    await page.getByRole("heading", { name: "Серверы", exact: true }).waitFor({ state: "visible" });

    // Import Upstream-A & Upstream-B together
    await page.getByRole("button", { name: "Импорт", exact: true }).click();
    await page
      .locator("textarea")
      .fill(`socks5://127.0.0.1:${ctx.socksAPort}#Upstream-A\nsocks5://127.0.0.1:${ctx.socksBPort}#Upstream-B`);
    await page.getByRole("button", { name: "Импортировать", exact: true }).click();
    await page.getByText("Upstream-A", { exact: true }).waitFor({ state: "visible", timeout: 8_000 });
    await page.getByText("Upstream-B", { exact: true }).waitFor({ state: "visible", timeout: 8_000 });

    // Import VLESS Reality with leading-zero short-id
    await page.getByRole("button", { name: "Импорт", exact: true }).click();
    await page
      .locator("textarea")
      .fill(
        "vless://11111111-1111-1111-1111-111111111111@198.51.100.2:443?security=reality&sni=example.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=01234567&type=tcp#E2E-VLESS",
      );
    await page.getByRole("button", { name: "Импортировать", exact: true }).click();
    await page.getByText("E2E-VLESS", { exact: true }).waitFor({ state: "visible", timeout: 8_000 });

    const vlessCard = page.locator('[role="button"]', { hasText: "E2E-VLESS" }).first();
    await vlessCard.getByRole("button", { name: "Редактировать YAML", exact: true }).click();
    const yamlArea = page.locator("textarea");
    await yamlArea.waitFor({ state: "visible", timeout: 8_000 });
    const yamlContent = await yamlArea.inputValue();
    assert(yamlContent.includes("01234567"), `YAML editor lost short-id: ${yamlContent}`);
    await page.getByRole("button", { name: "Сохранить YAML", exact: true }).click();
    await yamlArea.waitFor({ state: "hidden", timeout: 8_000 });

    await vlessCard.getByRole("button", { name: "Удалить профиль", exact: true }).click();
    await page.getByText("E2E-VLESS", { exact: true }).waitFor({ state: "hidden", timeout: 8_000 });
    await ctx.assertHealthyUi("Servers tab");
  });
}

export async function runAppsScanAndMsixScenario(ctx: E2eContext): Promise<void> {
  const { page } = ctx;
  await runStep("Apps tab: live Windows scan, MSIX regression, toggle app rule", async () => {
    await page
      .locator('nav[aria-label="Навигация"]')
      .getByRole("button", { name: /^Приложения/ })
      .click();
    await page.getByRole("heading", { name: "Приложения", exact: true }).waitFor({ state: "visible" });
    await page.getByText("E2E MSIX Regression Check").waitFor({ state: "visible", timeout: 10_000 });

    await page.waitForFunction(() => document.querySelectorAll('button[role="switch"]').length >= 3, undefined, {
      timeout: 10_000,
    });

    const msixSwitch = page.getByRole("switch", {
      name: "VPN для E2E MSIX Regression Check",
    });
    await msixSwitch.click();
    await page.waitForFunction(
      () =>
        document
          .querySelector('button[aria-label="VPN для E2E MSIX Regression Check"]')
          ?.getAttribute("aria-checked") === "true",
      undefined,
      { timeout: 5_000 },
    );
    await msixSwitch.click();
    await page.waitForFunction(
      () =>
        document
          .querySelector('button[aria-label="VPN для E2E MSIX Regression Check"]')
          ?.getAttribute("aria-checked") === "false",
      undefined,
      { timeout: 5_000 },
    );
    await ctx.assertHealthyUi("Apps tab");
  });
}

export async function runRulesCrudScenario(ctx: E2eContext): Promise<void> {
  const { page } = ctx;
  await runStep("Rules tab: add custom rule, verify persistence, delete", async () => {
    await page
      .locator('nav[aria-label="Навигация"]')
      .getByRole("button", { name: /^Правила/ })
      .click();
    await page.getByRole("heading", { name: "Правила", exact: true }).waitFor({ state: "visible" });
    await page.getByText("e2e-proxy.lark.test").waitFor({ state: "visible" });

    const ruleInput = page.locator('form input[type="text"]').first();
    await ruleInput.fill("e2e-added.example.com");
    await page.locator('form button[type="submit"]').click();
    await page.getByText("e2e-added.example.com", { exact: true }).waitFor({ state: "visible", timeout: 5_000 });

    const addedRow = page
      .locator("div", { hasText: "e2e-added.example.com" })
      .filter({
        has: page.getByRole("button", { name: "Удалить правило", exact: true }),
      })
      .last();
    await addedRow.hover();
    await addedRow.getByRole("button", { name: "Удалить правило", exact: true }).click();
    await page.getByText("e2e-added.example.com", { exact: true }).waitFor({ state: "hidden", timeout: 5_000 });
    await ctx.assertHealthyUi("Rules tab");
  });
}

async function verifyComponentsAndServiceTab(ctx: E2eContext): Promise<void> {
  const { page } = ctx;
  await page.getByRole("tab", { name: "Компоненты", exact: true }).click();
  await page
    .getByRole("button", { name: "Проверить обновления", exact: true })
    .waitFor({ state: "visible", timeout: 5_000 });
  await page.getByText("Ядро mihomo", { exact: true }).waitFor({ state: "visible", timeout: 5_000 });
  await page.getByText("Geo-базы (RU / Private)", { exact: true }).waitFor({ state: "visible", timeout: 5_000 });

  const uninstallBtn = page.getByRole("button", {
    name: "Удалить службу",
    exact: true,
  });
  await uninstallBtn.waitFor({ state: "visible", timeout: 8_000 });

  await uninstallBtn.click();
  const installBtn = page.getByRole("button", {
    name: "Установить службу",
    exact: true,
  });
  await installBtn.waitFor({ state: "visible", timeout: 8_000 });

  await installBtn.click();
  await uninstallBtn.waitFor({ state: "visible", timeout: 8_000 });
  const reinstallBtn = page.getByRole("button", {
    name: "Переустановить",
    exact: true,
  });
  await reinstallBtn.waitFor({ state: "visible", timeout: 8_000 });
  await reinstallBtn.click();
  await uninstallBtn.waitFor({ state: "visible", timeout: 8_000 });

  const svcAfter = await invokeTauriCommand<Record<string, unknown>>(page, "get_service_status");
  assert(
    svcAfter.installed === true && svcAfter.running === true && svcAfter.pipeConnected === true,
    `Expected installed/running/pipeConnected=true after 1-click reinstall, got: ${JSON.stringify(svcAfter)}`,
  );
  await ctx.assertHealthyUi("Settings -> Components tab");
}

async function verifyNetworkSettingsTab(ctx: E2eContext): Promise<void> {
  const { page } = ctx;
  await page.getByRole("tab", { name: "Сеть", exact: true }).click();
  const strictInput = page.locator('label:has-text("Strict") input');
  await strictInput.waitFor({ state: "visible", timeout: 5_000 });
  await strictInput.fill(String(ctx.testStandardPort));
  await strictInput.blur();
  await page.getByText("должны различаться").waitFor({ state: "visible", timeout: 5_000 });
  assert(
    (await strictInput.inputValue()) === String(ctx.testStrictPort),
    "Strict port did not revert after collision rejection",
  );

  const quicSwitch = page.getByRole("switch", {
    name: "Блокировать QUIC UDP 443",
    exact: true,
  });
  await quicSwitch.click();
  await sleep(150);
  await quicSwitch.click();

  const physBindSwitch = page.getByRole("switch", {
    name: "Привязывать к физическому адаптеру",
    exact: true,
  });
  assert(
    (await physBindSwitch.getAttribute("aria-checked")) === "true",
    "Expected bindPhysicalInterface switch to default to true",
  );
  await physBindSwitch.click();
  await sleep(120);
  assert(
    (await physBindSwitch.getAttribute("aria-checked")) === "false",
    "Expected bindPhysicalInterface switch to toggle off",
  );
  await physBindSwitch.click();
  await sleep(120);

  const protectedDnsSwitch = page.getByRole("switch", {
    name: "Защищённый DNS (DoH)",
    exact: true,
  });
  assert(
    (await protectedDnsSwitch.getAttribute("aria-checked")) === "false",
    "Expected protectedDns switch to default to false",
  );
  await protectedDnsSwitch.click();
  await sleep(120);
  assert(
    (await protectedDnsSwitch.getAttribute("aria-checked")) === "true",
    "Expected protectedDns switch to toggle on",
  );
  await protectedDnsSwitch.click();
  await sleep(120);
  await ctx.assertHealthyUi("Settings -> Network tab");
}

export async function runSettingsTabsScenario(ctx: E2eContext): Promise<void> {
  const { page } = ctx;
  await runStep(
    "Settings tabs: components, service reinstall, port guard, activeProfileId survives toggles",
    async () => {
      await page
        .locator('nav[aria-label="Навигация"]')
        .getByRole("button", { name: /^Настройки/ })
        .click();
      await page.getByRole("heading", { name: "Настройки", exact: true }).waitFor({ state: "visible" });

      // General tab: theme toggle
      await page.getByRole("button", { name: "Светлая", exact: true }).click();
      await sleep(100);
      await page.getByRole("button", { name: "Тёмная", exact: true }).click();
      await ctx.assertHealthyUi("Settings -> General tab");

      await verifyComponentsAndServiceTab(ctx);
      await verifyNetworkSettingsTab(ctx);

      // Diagnostics tab
      await page.getByRole("tab", { name: "Диагностика", exact: true }).click();
      await page
        .getByText("Диагностика UDP / MTU / NAT", { exact: true })
        .waitFor({ state: "visible", timeout: 5_000 });
      await page.getByText("Журнал mihomo", { exact: true }).waitFor({ state: "visible", timeout: 5_000 });
      await ctx.assertHealthyUi("Settings -> Diagnostics tab");

      // Optional local module tab (when --expect-module is specified)
      if (ctx.opts.expectModuleTab) {
        const modPattern = new RegExp(ctx.opts.expectModuleTab, "i");
        await page.getByRole("tab", { name: modPattern }).click();
        await page.getByText(modPattern).first().waitFor({ state: "visible", timeout: 5_000 });
        await ctx.assertHealthyUi(`Settings -> ${ctx.opts.expectModuleTab} tab`);
      }

      // Regression check: Dashboard MUST still display "Upstream-A" (not "Выбрать сервер")
      await page
        .locator('nav[aria-label="Навигация"]')
        .getByRole("button", { name: /^Главная/ })
        .click();
      await page.getByText("Upstream-A", { exact: true }).waitFor({ state: "visible", timeout: 5_000 });
      assert(
        (await page.getByText("Выбрать сервер", { exact: true }).count()) === 0,
        "Settings update wiped activeProfileId back to 'Выбрать сервер'!",
      );
    },
  );
}
