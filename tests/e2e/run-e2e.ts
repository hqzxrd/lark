import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { chromium, type Browser, type Page } from "playwright-core";

interface CliOptions {
  binary: string;
  serviceBinary: string;
  expectModuleTab: string | null;
  screenshotsDir: string;
  keepTemp: boolean;
}

interface HostSnapshot {
  proxyEnable: string;
  proxyServer: string;
  runLark: string;
}

interface UpstreamStats {
  proxiedConnections: number;
  proxiedBytes: number;
  targetsSeen: string[];
}

function parseArgs(argv: string[]): CliOptions {
  const repoRoot = process.cwd();
  let binary = path.resolve(repoRoot, "src-tauri/target/release/lark.exe");
  let serviceBinary = "";
  let expectModuleTab: string | null = null;
  let screenshotsDir = path.resolve(repoRoot, "tests/e2e/artifacts");
  let keepTemp = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--binary" && argv[i + 1]) {
      binary = path.resolve(repoRoot, argv[++i]);
    } else if (arg === "--service-binary" && argv[i + 1]) {
      serviceBinary = path.resolve(repoRoot, argv[++i]);
    } else if (arg === "--expect-module" && argv[i + 1]) {
      expectModuleTab = argv[++i];
    } else if (arg === "--screenshots-dir" && argv[i + 1]) {
      screenshotsDir = path.resolve(repoRoot, argv[++i]);
    } else if (arg === "--keep-temp") {
      keepTemp = true;
    }
  }

  if (!serviceBinary) {
    const binDir = path.dirname(binary);
    const candidates = [
      path.join(binDir, "lark-service.exe"),
      path.join(repoRoot, "src-tauri/target/release/lark-service.exe"),
    ];
    serviceBinary = candidates.find((p) => fs.existsSync(p)) ?? candidates[0];
  }

  return { binary, serviceBinary, expectModuleTab, screenshotsDir, keepTemp };
}

function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      if (addr && typeof addr === "object") {
        const port = addr.port;
        srv.close(() => resolve(port));
      } else {
        srv.close(() => reject(new Error("Failed to allocate free TCP port")));
      }
    });
  });
}

function readRegValue(keyPath: string, valueName: string): string {
  const res = spawnSync(
    "powershell.exe",
    [
      "-NoProfile",
      "-Command",
      `(Get-ItemProperty -Path '${keyPath}' -Name '${valueName}' -ErrorAction SilentlyContinue).'${valueName}'`,
    ],
    { encoding: "utf8" }
  );
  return (res.stdout ?? "").trim();
}

function snapshotHostState(): HostSnapshot {
  return {
    proxyEnable: readRegValue(
      "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
      "ProxyEnable"
    ),
    proxyServer: readRegValue(
      "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
      "ProxyServer"
    ),
    runLark: readRegValue(
      "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
      "Lark"
    ),
  };
}

function startLocalEchoServer(): Promise<{ server: http.Server; port: number }> {
  const payload32k = "LARK_E2E_OK_".repeat(2800); // ~33.6 KB
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      if (req.url === "/generate_204") {
        res.writeHead(204, { "Content-Length": "0", Connection: "keep-alive" });
        res.end();
        return;
      }
      if (req.url === "/slow-stream") {
        res.writeHead(200, {
          "Content-Type": "text/plain",
          Connection: "close",
        });
        res.write("stream-start\n");
        const timer = setTimeout(() => {
          res.end("stream-end\n");
        }, 6_000);
        req.on("close", () => clearTimeout(timer));
        return;
      }
      const body = JSON.stringify({
        ok: true,
        path: req.url ?? "/",
        host: req.headers.host ?? "",
        bytes: payload32k.length,
        payload: payload32k,
      });
      res.writeHead(200, {
        "Content-Type": "application/json",
        "Content-Length": Buffer.byteLength(body),
        Connection: "close",
      });
      res.end(body);
    });
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr !== "object") {
        reject(new Error("Echo server failed to bind"));
        return;
      }
      resolve({ server, port: addr.port });
    });
  });
}

function startLocalSocks5Upstream(
  redirectTargetPort: number
): Promise<{ server: net.Server; port: number; stats: UpstreamStats }> {
  const stats: UpstreamStats = {
    proxiedConnections: 0,
    proxiedBytes: 0,
    targetsSeen: [],
  };

  return new Promise((resolve, reject) => {
    const server = net.createServer((client) => {
      let stage: "greeting" | "request" | "relay" = "greeting";
      let buf = Buffer.alloc(0);

      const onData = (chunk: Buffer) => {
        if (stage === "relay") return;
        buf = Buffer.concat([buf, chunk]);

        if (stage === "greeting") {
          if (buf.length < 2) return;
          const ver = buf[0];
          const nMethods = buf[1];
          if (ver !== 0x05) {
            client.destroy();
            return;
          }
          if (buf.length < 2 + nMethods) return;
          buf = buf.subarray(2 + nMethods);
          client.write(Buffer.from([0x05, 0x00]));
          stage = "request";
        }

        if (stage === "request") {
          if (buf.length < 4) return;
          const ver = buf[0];
          const cmd = buf[1];
          const atyp = buf[3];
          if (ver !== 0x05 || cmd !== 0x01) {
            client.end(Buffer.from([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
            return;
          }

          let host = "";
          let headerLen = 0;
          if (atyp === 0x01) {
            if (buf.length < 10) return;
            host = `${buf[4]}.${buf[5]}.${buf[6]}.${buf[7]}`;
            headerLen = 10;
          } else if (atyp === 0x03) {
            if (buf.length < 5) return;
            const len = buf[4];
            if (buf.length < 5 + len + 2) return;
            host = buf.subarray(5, 5 + len).toString("utf8");
            headerLen = 5 + len + 2;
          } else if (atyp === 0x04) {
            if (buf.length < 22) return;
            host = "::1";
            headerLen = 22;
          } else {
            client.end(Buffer.from([0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
            return;
          }

          const port = buf.readUInt16BE(headerLen - 2);
          const trailing = buf.subarray(headerLen);
          buf = Buffer.alloc(0);
          stage = "relay";
          client.off("data", onData);

          stats.proxiedConnections++;
          stats.targetsSeen.push(`${host}:${port}`);

          const dialHost =
            host.endsWith(".lark.test") || host === "198.51.100.1"
              ? "127.0.0.1"
              : host;
          const dialPort =
            host.endsWith(".lark.test") || host === "198.51.100.1"
              ? redirectTargetPort
              : port;

          const upstream = net.createConnection({ host: dialHost, port: dialPort }, () => {
            client.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
            if (trailing.length > 0) {
              stats.proxiedBytes += trailing.length;
              upstream.write(trailing);
            }
            client.on("data", (d) => {
              stats.proxiedBytes += d.length;
            });
            upstream.on("data", (d) => {
              stats.proxiedBytes += d.length;
            });
            client.pipe(upstream);
            upstream.pipe(client);
          });

          upstream.on("error", () => {
            if (!client.destroyed) {
              client.end(Buffer.from([0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
            }
          });
          client.on("error", () => upstream.destroy());
        }
      };

      client.on("data", onData);
      client.on("error", () => {});
    });

    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr !== "object") {
        reject(new Error("SOCKS5 upstream failed to bind"));
        return;
      }
      resolve({ server, port: addr.port, stats });
    });
  });
}

function httpGetViaProxy(
  proxyPort: number,
  targetUrl: string,
  timeoutMs = 8_000
): Promise<{ statusCode: number; body: string }> {
  const parsed = new URL(targetUrl);
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(hardTimer);
      fn();
    };
    const req = http.request(
      {
        host: "127.0.0.1",
        port: proxyPort,
        method: "GET",
        path: targetUrl,
        headers: {
          Host: parsed.host,
          Connection: "close",
        },
        timeout: timeoutMs,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
        res.on("end", () => {
          finish(() =>
            resolve({
              statusCode: res.statusCode ?? 0,
              body: Buffer.concat(chunks).toString("utf8"),
            })
          );
        });
        res.on("aborted", () => {
          finish(() => reject(new Error("Proxy response aborted")));
        });
        res.on("error", (err) => {
          finish(() => reject(err));
        });
        res.on("close", () => {
          finish(() =>
            resolve({
              statusCode: res.statusCode ?? 0,
              body: Buffer.concat(chunks).toString("utf8"),
            })
          );
        });
      }
    );
    const hardTimer = setTimeout(() => {
      req.destroy();
      finish(() => reject(new Error(`Proxy request hard-timed out after ${timeoutMs}ms`)));
    }, timeoutMs);
    req.on("timeout", () => {
      req.destroy();
      finish(() => reject(new Error(`Proxy request timed out after ${timeoutMs}ms`)));
    });
    req.on("error", (err) => finish(() => reject(err)));
    req.end();
  });
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

async function waitForCdp(port: number, timeoutMs = 20_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`http://127.0.0.1:${port}/json/version`);
      if (res.ok) return;
    } catch {
      // retry until WebView2 starts listening
    }
    await sleep(200);
  }
  throw new Error(`WebView2 CDP endpoint on 127.0.0.1:${port} did not become ready within ${timeoutMs}ms`);
}

async function waitForLarkPage(browser: Browser, timeoutMs = 15_000): Promise<Page> {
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

function killProcessTree(proc: ChildProcess | null): void {
  if (!proc || proc.pid === undefined) return;
  try {
    spawnSync("taskkill.exe", ["/PID", String(proc.pid), "/T", "/F"], {
      stdio: "ignore",
    });
  } catch {
    try {
      proc.kill("SIGKILL");
    } catch {
      // ignore
    }
  }
}

function findIsolatedMihomoPid(tempRoot: string): number | null {
  const escaped = tempRoot.replace(/'/g, "''");
  const res = spawnSync(
    "powershell.exe",
    [
      "-NoProfile",
      "-Command",
      `$p = Get-CimInstance Win32_Process -Filter "Name='mihomo.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -and $_.CommandLine.IndexOf('${escaped}', [System.StringComparison]::OrdinalIgnoreCase) -ge 0 } | Select-Object -First 1 -ExpandProperty ProcessId; if ($p) { Write-Output $p }`,
    ],
    { encoding: "utf8" }
  );
  const raw = (res.stdout ?? "").trim();
  const parsed = Number(raw);
  return Number.isInteger(parsed) && parsed > 0 ? parsed : null;
}

interface MockKillSwitchEvent {
  blockActive: boolean;
  targetsCount: number;
  transientTargetsCount: number;
  transientPaths?: string[];
}

interface MockServiceStateSnapshot {
  recordedRequests?: string[];
  ksEvents?: MockKillSwitchEvent[];
  wfpDynamicActive?: boolean;
  proxifyreRunning?: boolean;
}

function readMockServiceState(statePath: string): MockServiceStateSnapshot {
  return JSON.parse(fs.readFileSync(statePath, "utf8")) as MockServiceStateSnapshot;
}

function assert(cond: unknown, message: string): asserts cond {
  if (!cond) {
    throw new Error(`ASSERTION FAILED: ${message}`);
  }
}

async function runStep(name: string, fn: () => Promise<void>): Promise<void> {
  const started = Date.now();
  process.stdout.write(`  [RUN ] ${name} ... `);
  try {
    await fn();
    console.log(`PASS (${Date.now() - started}ms)`);
  } catch (err) {
    console.log(`FAIL (${Date.now() - started}ms)`);
    throw err;
  }
}

async function main(): Promise<void> {
  const opts = parseArgs(process.argv.slice(2));
  assert(fs.existsSync(opts.binary), `Lark binary not found: ${opts.binary}`);
  assert(
    fs.existsSync(opts.serviceBinary),
    `lark-service binary not found: ${opts.serviceBinary}`
  );

  const repoBinDir = path.resolve(process.cwd(), "bin");
  assert(
    fs.existsSync(path.join(repoBinDir, "mihomo.exe")),
    `mihomo.exe not found in ${repoBinDir}`
  );

  console.log(`\n=== Lark Automated Live E2E Verification ===`);
  console.log(`Binary:         ${opts.binary}`);
  console.log(`Service binary: ${opts.serviceBinary}`);
  console.log(`Variant:        ${opts.expectModuleTab ? `local-modules (${opts.expectModuleTab})` : "base"}\n`);

  const hostBefore = snapshotHostState();
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "lark-e2e-"));
  const configDir = path.join(tempRoot, "config");
  const profilesDir = path.join(configDir, "profiles");
  const runtimeDir = path.join(tempRoot, "runtime");
  const binDir = path.join(tempRoot, "bin");
  const webviewDataDir = path.join(tempRoot, "webview2-data");
  fs.mkdirSync(profilesDir, { recursive: true });
  fs.mkdirSync(runtimeDir, { recursive: true });
  fs.mkdirSync(webviewDataDir, { recursive: true });
  fs.mkdirSync(opts.screenshotsDir, { recursive: true });

  fs.symlinkSync(repoBinDir, binDir, "junction");

  const cdpPort = await getFreePort();
  const testStandardPort = await getFreePort();
  const testStrictPort = await getFreePort();
  const uniqueTag = `${process.pid}-${Date.now()}`;
  const testPipeName = `\\\\.\\pipe\\lark-test-e2e-${uniqueTag}`;
  const testMutexName = `Local\\LarkE2EMutex_${uniqueTag}`;
  const mockSvcStatePath = path.join(tempRoot, "mock-service-state.json");
  const mihomoYamlPath = path.join(runtimeDir, "mihomo.yaml");
  const mihomoLogPath = path.join(runtimeDir, "mihomo.log");

  // Create a synthetic multi-executable app folder to verify UI folder-scope detection (+1 .exe)
  // and one-click ExactPath -> PathPrefix expansion + duplicate child rule merge.
  const syntheticIdeDir = path.join(tempRoot, "MyTestIDE");
  const syntheticIdeExe = path.join(syntheticIdeDir, "MyTestIDE.exe");
  const syntheticIdeWorkerDir = path.join(syntheticIdeDir, "resources", "bin");
  const syntheticIdeWorkerExe = path.join(syntheticIdeWorkerDir, "worker.exe");
  fs.mkdirSync(syntheticIdeWorkerDir, { recursive: true });
  fs.writeFileSync(syntheticIdeExe, "MZ-DUMMY-IDE-SHELL");
  fs.writeFileSync(syntheticIdeWorkerExe, "MZ-DUMMY-IDE-WORKER");

  let echoServer: http.Server | null = null;
  let socksServerA: net.Server | null = null;
  let socksServerB: net.Server | null = null;
  let serviceProc: ChildProcess | null = null;
  let larkProc: ChildProcess | null = null;
  let browser: Browser | null = null;
  let activePage: Page | null = null;
  const pageErrors: string[] = [];
  const consoleErrors: string[] = [];

  try {
    const echo = await startLocalEchoServer();
    echoServer = echo.server;
    const socksA = await startLocalSocks5Upstream(echo.port);
    socksServerA = socksA.server;
    const socksB = await startLocalSocks5Upstream(echo.port);
    socksServerB = socksB.server;

    fs.writeFileSync(
      path.join(configDir, "settings.json"),
      JSON.stringify(
        {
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
        },
        null,
        2
      )
    );

    // Seed synthetic MSIX rule + real executable cmd.exe rule (initially disabled)
    fs.writeFileSync(
      path.join(configDir, "apps.json"),
      JSON.stringify(
        [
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
        ],
        null,
        2
      )
    );

    // Seed rules: e2e-proxy.lark.test -> PROXY, e2e-blocked.lark.test -> BLOCK
    fs.writeFileSync(
      path.join(configDir, "rules.json"),
      JSON.stringify(
        [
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
        ],
        null,
        2
      )
    );

    fs.writeFileSync(
      mockSvcStatePath,
      JSON.stringify(
        {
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
        },
        null,
        2
      )
    );

    serviceProc = spawn(
      opts.serviceBinary,
      [
        "--test-pipe",
        testPipeName,
        "--test-state",
        mockSvcStatePath,
        "--caller-exe",
        opts.binary,
      ],
      { stdio: ["ignore", "pipe", "pipe"] }
    );
    await sleep(400);
    assert(
      serviceProc.exitCode === null,
      `Test service pipe process exited prematurely (code=${serviceProc.exitCode})`
    );

    const larkEnv: NodeJS.ProcessEnv = {
      ...process.env,
      LARK_PORTABLE_DIR: tempRoot,
      LARK_SINGLE_INSTANCE_MUTEX: testMutexName,
      LARK_ISOLATED_TEST_MODE: "1",
      LARK_TEST_PIPE: testPipeName,
      LARK_TEST_SERVICE_STATE: mockSvcStatePath,
      LARK_TEST_DELAY_URL: `http://e2e-proxy.lark.test:${echo.port}/generate_204`,
      WEBVIEW2_USER_DATA_FOLDER: webviewDataDir,
      WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${cdpPort}`,
    };

    // 1. Launch & connect CDP
    await runStep("Launch real lark.exe & connect WebView2 CDP", async () => {
      larkProc = spawn(opts.binary, [], {
        cwd: tempRoot,
        env: larkEnv,
        stdio: ["ignore", "pipe", "pipe"],
      });
      await waitForCdp(cdpPort, 20_000);
      browser = await chromium.connectOverCDP(`http://127.0.0.1:${cdpPort}`);
      activePage = await waitForLarkPage(browser, 15_000);
      activePage.setDefaultTimeout(15_000);

      activePage.on("pageerror", (err) => {
        pageErrors.push(err.message);
      });
      activePage.on("console", (msg) => {
        if (msg.type() === "error") {
          consoleErrors.push(msg.text());
        }
      });

      await activePage.getByRole("button", { name: "Подключить VPN" }).waitFor({
        state: "visible",
        timeout: 15_000,
      });
    });

    const page = activePage!;

    const assertHealthyUi = async (context: string) => {
      assert(
        pageErrors.length === 0,
        `Uncaught pageerror(s) during ${context}: ${pageErrors.join(" | ")}`
      );
      const bodyText = (await page.locator("#root").innerText()).trim();
      assert(
        bodyText.length > 20,
        `Blank/crashed UI detected during ${context} (root text length=${bodyText.length})`
      );
      assert(
        !bodyText.includes("Ошибка интерфейса") && !bodyText.includes("Ошибка на вкладке"),
        `ErrorBoundary triggered during ${context}`
      );
    };

    // 2. Single-instance enforcement
    await runStep("Verify single-instance blocks duplicate lark.exe", async () => {
      const second = spawn(opts.binary, [], {
        cwd: tempRoot,
        env: {
          ...larkEnv,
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
      assert(larkProc?.exitCode === null, "Primary lark.exe died unexpectedly");
    });

    // 3. Servers tab: import Upstream-A, Upstream-B, and VLESS Reality (edit YAML + delete)
    await runStep("Servers tab: import 2 upstreams + VLESS Reality, edit YAML, delete", async () => {
      await page.locator('nav[aria-label="Навигация"]').getByRole("button", { name: /^Серверы/ }).click();
      await page.getByRole("heading", { name: "Серверы", exact: true }).waitFor({ state: "visible" });

      // Import Upstream-A & Upstream-B together
      await page.getByRole("button", { name: "Импорт", exact: true }).click();
      await page
        .locator("textarea")
        .fill(
          `socks5://127.0.0.1:${socksA.port}#Upstream-A\nsocks5://127.0.0.1:${socksB.port}#Upstream-B`
        );
      await page.getByRole("button", { name: "Импортировать", exact: true }).click();
      await page.getByText("Upstream-A", { exact: true }).waitFor({ state: "visible", timeout: 8_000 });
      await page.getByText("Upstream-B", { exact: true }).waitFor({ state: "visible", timeout: 8_000 });

      // Import VLESS Reality with leading-zero short-id
      await page.getByRole("button", { name: "Импорт", exact: true }).click();
      await page
        .locator("textarea")
        .fill(
          "vless://11111111-1111-1111-1111-111111111111@198.51.100.2:443?security=reality&sni=example.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=01234567&type=tcp#E2E-VLESS"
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
      await assertHealthyUi("Servers tab");
    });

    // 4. Apps tab: live Win32 scan + MSIX regression + VPN toggle clears Kill-Switch
    await runStep("Apps tab: live Windows scan, MSIX regression, toggle app rule", async () => {
      await page.locator('nav[aria-label="Навигация"]').getByRole("button", { name: /^Приложения/ }).click();
      await page.getByRole("heading", { name: "Приложения", exact: true }).waitFor({ state: "visible" });
      await page.getByText("E2E MSIX Regression Check").waitFor({ state: "visible", timeout: 10_000 });

      await page.waitForFunction(
        () => document.querySelectorAll('button[role="switch"]').length >= 3,
        undefined,
        { timeout: 10_000 }
      );

      const msixSwitch = page.getByRole("switch", { name: "VPN для E2E MSIX Regression Check" });
      await msixSwitch.click();
      await page.waitForFunction(
        () =>
          document
            .querySelector('button[aria-label="VPN для E2E MSIX Regression Check"]')
            ?.getAttribute("aria-checked") === "true",
        undefined,
        { timeout: 5_000 }
      );
      await msixSwitch.click();
      await page.waitForFunction(
        () =>
          document
            .querySelector('button[aria-label="VPN для E2E MSIX Regression Check"]')
            ?.getAttribute("aria-checked") === "false",
        undefined,
        { timeout: 5_000 }
      );
      await assertHealthyUi("Apps tab");
    });

    // 5. Rules tab: add, verify, delete
    await runStep("Rules tab: add custom rule, verify persistence, delete", async () => {
      await page.locator('nav[aria-label="Навигация"]').getByRole("button", { name: /^Правила/ }).click();
      await page.getByRole("heading", { name: "Правила", exact: true }).waitFor({ state: "visible" });
      await page.getByText("e2e-proxy.lark.test").waitFor({ state: "visible" });

      const ruleInput = page.locator('form input[type="text"]').first();
      await ruleInput.fill("e2e-added.example.com");
      await page.locator('form button[type="submit"]').click();
      await page.getByText("e2e-added.example.com", { exact: true }).waitFor({ state: "visible", timeout: 5_000 });

      const addedRow = page
        .locator("div", { hasText: "e2e-added.example.com" })
        .filter({ has: page.getByRole("button", { name: "Удалить правило", exact: true }) })
        .last();
      await addedRow.hover();
      await addedRow.getByRole("button", { name: "Удалить правило", exact: true }).click();
      await page.getByText("e2e-added.example.com", { exact: true }).waitFor({ state: "hidden", timeout: 5_000 });
      await assertHealthyUi("Rules tab");
    });

    // 6. Settings tabs: General, Components (update buttons + service 1-click reinstall), Network (port guard + QUIC), Diagnostics
    await runStep("Settings tabs: components, service reinstall, port guard, activeProfileId survives toggles", async () => {
      await page.locator('nav[aria-label="Навигация"]').getByRole("button", { name: /^Настройки/ }).click();
      await page.getByRole("heading", { name: "Настройки", exact: true }).waitFor({ state: "visible" });

      // General tab (default): theme toggle + portable folder indicator
      await page.getByRole("button", { name: "Светлая", exact: true }).click();
      await sleep(100);
      await page.getByRole("button", { name: "Тёмная", exact: true }).click();
      await assertHealthyUi("Settings -> General tab");

      // Components tab: verify component download/update buttons + service uninstall/install/reinstall
      await page.getByRole("tab", { name: "Компоненты", exact: true }).click();
      await page.getByRole("button", { name: "Проверить обновления", exact: true }).waitFor({ state: "visible", timeout: 5_000 });
      await page.getByText("Ядро mihomo", { exact: true }).waitFor({ state: "visible", timeout: 5_000 });
      await page.getByText("Geo-базы (RU / Private)", { exact: true }).waitFor({ state: "visible", timeout: 5_000 });

      const uninstallBtn = page.getByRole("button", { name: "Удалить службу", exact: true });
      await uninstallBtn.waitFor({ state: "visible", timeout: 8_000 });

      await uninstallBtn.click();
      const installBtn = page.getByRole("button", { name: "Установить службу", exact: true });
      await installBtn.waitFor({ state: "visible", timeout: 8_000 });

      await installBtn.click();
      await uninstallBtn.waitFor({ state: "visible", timeout: 8_000 });
      const reinstallBtn = page.getByRole("button", { name: "Переустановить", exact: true });
      await reinstallBtn.waitFor({ state: "visible", timeout: 8_000 });
      await reinstallBtn.click();
      await uninstallBtn.waitFor({ state: "visible", timeout: 8_000 });

      const svcAfter = await page.evaluate(async () => {
        const inv = (window as unknown as {
          __TAURI_INTERNALS__: { invoke: (cmd: string) => Promise<Record<string, unknown>> };
        }).__TAURI_INTERNALS__.invoke;
        return await inv("get_service_status");
      });
      assert(
        svcAfter.installed === true &&
          svcAfter.running === true &&
          svcAfter.pipeConnected === true,
        `Expected installed/running/pipeConnected=true after 1-click reinstall, got: ${JSON.stringify(svcAfter)}`
      );
      await assertHealthyUi("Settings -> Components tab");

      // Network tab: port collision guard + QUIC toggle
      await page.getByRole("tab", { name: "Сеть", exact: true }).click();
      const strictInput = page.locator('label:has-text("Strict") input');
      await strictInput.waitFor({ state: "visible", timeout: 5_000 });
      await strictInput.fill(String(testStandardPort));
      await strictInput.blur();
      await page.getByText("должны различаться").waitFor({ state: "visible", timeout: 5_000 });
      assert(
        (await strictInput.inputValue()) === String(testStrictPort),
        "Strict port did not revert after collision rejection"
      );

      const quicSwitch = page.getByRole("switch", { name: "Блокировать QUIC UDP 443", exact: true });
      await quicSwitch.click();
      await sleep(150);
      await quicSwitch.click();

      const physBindSwitch = page.getByRole("switch", {
        name: "Привязывать к физическому адаптеру",
        exact: true,
      });
      assert(
        (await physBindSwitch.getAttribute("aria-checked")) === "true",
        "Expected bindPhysicalInterface switch to default to true"
      );
      await physBindSwitch.click();
      await sleep(120);
      assert(
        (await physBindSwitch.getAttribute("aria-checked")) === "false",
        "Expected bindPhysicalInterface switch to toggle off"
      );
      await physBindSwitch.click();
      await sleep(120);

      const protectedDnsSwitch = page.getByRole("switch", {
        name: "Защищённый DNS (DoH)",
        exact: true,
      });
      assert(
        (await protectedDnsSwitch.getAttribute("aria-checked")) === "false",
        "Expected protectedDns switch to default to false"
      );
      await protectedDnsSwitch.click();
      await sleep(120);
      assert(
        (await protectedDnsSwitch.getAttribute("aria-checked")) === "true",
        "Expected protectedDns switch to toggle on"
      );
      await protectedDnsSwitch.click();
      await sleep(120);
      await assertHealthyUi("Settings -> Network tab");

      // Diagnostics tab: UDP diagnostics + mihomo log viewer
      await page.getByRole("tab", { name: "Диагностика", exact: true }).click();
      await page.getByText("Диагностика UDP / MTU / NAT", { exact: true }).waitFor({ state: "visible", timeout: 5_000 });
      await page.getByText("Журнал mihomo", { exact: true }).waitFor({ state: "visible", timeout: 5_000 });
      await assertHealthyUi("Settings -> Diagnostics tab");

      // Optional local module tab (when --expect-module is specified)
      if (opts.expectModuleTab) {
        const modPattern = new RegExp(opts.expectModuleTab, "i");
        await page.getByRole("tab", { name: modPattern }).click();
        await page.getByText(modPattern).first().waitFor({ state: "visible", timeout: 5_000 });
        await assertHealthyUi(`Settings -> ${opts.expectModuleTab} tab`);
      }

      // Regression check for P0 Bug #1: Dashboard MUST still display "Upstream-A" (NOT "Выбрать сервер")!
      await page.locator('nav[aria-label="Навигация"]').getByRole("button", { name: /^Главная/ }).click();
      await page.getByText("Upstream-A", { exact: true }).waitFor({ state: "visible", timeout: 5_000 });
      assert(
        (await page.getByText("Выбрать сервер", { exact: true }).count()) === 0,
        "Settings update wiped activeProfileId back to 'Выбрать сервер'!"
      );
    });

    // 7. Port conflict pre-flight check & clean recovery
    await runStep("Dashboard: port conflict detection & clean recovery", async () => {
      const blocker = net.createServer();
      await new Promise<void>((res, rej) => {
        blocker.once("error", rej);
        blocker.listen(testStandardPort, "127.0.0.1", () => res());
      });
      try {
        await page.getByRole("button", { name: "Подключить VPN", exact: true }).click();
        await page.getByText("Ошибка", { exact: true }).first().waitFor({ state: "visible", timeout: 8_000 });
        await page.getByText(/уже занят/i).first().waitFor({ state: "visible", timeout: 5_000 });
      } finally {
        await new Promise<void>((res) => blocker.close(() => res()));
      }
      await assertHealthyUi("Port conflict check");
    });

    // 8. Live Connect + Auth-Free Proxy + BLOCK rule + Live Profile Switch A->B + Live Routing Toggles + Ping + Connections
    await runStep("Dashboard: live mihomo connect, auth-free proxy, BLOCK rule, A->B switch & ping", async () => {
      await page.getByRole("button", { name: "Подключить VPN", exact: true }).click();
      await page.getByText("Подключено", { exact: true }).waitFor({ state: "visible", timeout: 15_000 });

      // Standard & Strict ports must accept auth-free requests (ZERO HTTP 407!)
      const resStd = await httpGetViaProxy(
        testStandardPort,
        `http://e2e-proxy.lark.test:${echo.port}/echo`
      );
      assert(resStd.statusCode === 200, `Standard port returned ${resStd.statusCode} (expected 200)`);
      assert(JSON.parse(resStd.body).ok === true, "Invalid echo payload on Standard port");

      const resStrict = await httpGetViaProxy(
        testStrictPort,
        `http://e2e-proxy.lark.test:${echo.port}/echo`
      );
      assert(resStrict.statusCode === 200, `Strict port returned ${resStrict.statusCode} (expected 200)`);

      // Verify BLOCK rule actually blocks e2e-blocked.lark.test through Standard port
      let blockedOk = false;
      try {
        const resBlocked = await httpGetViaProxy(
          testStandardPort,
          `http://e2e-blocked.lark.test:${echo.port}/echo`,
          4_000
        );
        blockedOk = resBlocked.statusCode >= 400;
      } catch {
        blockedOk = true; // TCP reset/close on REJECT
      }
      assert(blockedOk, "BLOCK rule failed to reject e2e-blocked.lark.test!");

      // Burst requests so /traffic WebSocket updates Dashboard session totals
      for (let i = 0; i < 3; i++) {
        const r = await httpGetViaProxy(
          testStandardPort,
          `http://e2e-proxy.lark.test:${echo.port}/echo?n=${i}`
        );
        assert(r.statusCode === 200, `Burst ${i} failed (${r.statusCode})`);
      }
      assert(
        socksA.stats.proxiedConnections >= 5 && socksA.stats.proxiedBytes > 100_000,
        `Upstream-A stats too low: ${JSON.stringify(socksA.stats)}`
      );

      await page.waitForFunction(
        () => /\d+(\.\d+)?\s*(KB|КБ|MB|МБ)/i.test(document.body.innerText),
        undefined,
        { timeout: 6_000 }
      );

      // Verify generated runtime/mihomo.yaml has unified-delay + QUIC reject + RU direct + encrypted DNS (no plaintext leaks)
      const yaml1 = fs.readFileSync(mihomoYamlPath, "utf8");
      assert(
        yaml1.includes("unified-delay: true"),
        "mihomo.yaml missing unified-delay: true"
      );
      assert(
        yaml1.includes("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"),
        "mihomo.yaml missing QUIC reject rule"
      );
      assert(
        yaml1.includes("GEOIP,RU,DIRECT,no-resolve"),
        "mihomo.yaml missing GEOIP,RU,DIRECT,no-resolve"
      );
      assert(
        yaml1.includes("dns:") &&
          yaml1.includes("enhanced-mode: normal") &&
          yaml1.includes("respect-rules: true") &&
          yaml1.includes("tls://1.1.1.1") &&
          yaml1.includes("https://1.1.1.1/dns-query") &&
          yaml1.includes("https://common.dot.dns.yandex.net/dns-query"),
        "mihomo.yaml missing encrypted DoH/DoT dns: section"
      );
      assert(
        !yaml1.includes("listen: 127.0.0.1:53"),
        "mihomo.yaml unexpectedly bound DNS port 53 while protectedDns=false"
      );
      assert(
        !yaml1.includes("- 77.88.8.8"),
        "mihomo.yaml still contains plaintext 77.88.8.8 DNS server"
      );

      // Record mihomo.exe PID and ProxiFyre ApplyInterceptorConfig count before live hot-reloads
      const mihomoPidBeforeHotReload = findIsolatedMihomoPid(tempRoot);
      assert(
        mihomoPidBeforeHotReload !== null,
        "Could not locate isolated mihomo.exe PID after Connect"
      );
      const applyCountBeforeHotReload = (
        readMockServiceState(mockSvcStatePath).recordedRequests ?? []
      ).filter((r) => r === "ApplyInterceptorConfig").length;

      // Verify automatic background ping populates live latency on Dashboard without clicking "Тест пинга"
      await page.waitForFunction(
        () => {
          const m = document.body.innerText.match(/(\d+)\s*ms/i);
          return m !== null && Number(m[1]) < 1500;
        },
        undefined,
        { timeout: 8_000 }
      );

      // Toggle RU -> Direct OFF while connected and verify runtime/mihomo.yaml live-reloads seamlessly
      const ruSwitch = page.getByRole("switch", { name: "RU Direct", exact: true });
      await ruSwitch.click();
      await page.waitForFunction(
        () =>
          document
            .querySelector('button[aria-label="RU Direct"]')
            ?.getAttribute("aria-checked") === "false",
        undefined,
        { timeout: 8_000 }
      );
      const ruOffDeadline = Date.now() + 6_000;
      let yamlNoRu = "";
      while (Date.now() < ruOffDeadline) {
        yamlNoRu = fs.readFileSync(mihomoYamlPath, "utf8");
        if (!yamlNoRu.includes("GEOIP,RU,DIRECT,no-resolve")) break;
        await sleep(150);
      }
      assert(
        !yamlNoRu.includes("GEOIP,RU,DIRECT,no-resolve"),
        "mihomo.yaml did not remove RU Direct after live toggle"
      );
      await ruSwitch.click();
      const ruOnDeadline = Date.now() + 6_000;
      while (Date.now() < ruOnDeadline) {
        if (fs.readFileSync(mihomoYamlPath, "utf8").includes("GEOIP,RU,DIRECT,no-resolve")) break;
        await sleep(150);
      }

      // Switch profile from Upstream-A -> Upstream-B WHILE CONNECTED!
      await page.locator('nav[aria-label="Навигация"]').getByRole("button", { name: /^Серверы/ }).click();
      await page.locator('[role="button"]', { hasText: "Upstream-B" }).first().click();
      // Wait for truthful get_status to confirm activeProfileName === "Upstream-B" (after hot-reload completes)
      const switchDeadline = Date.now() + 8_000;
      let switchedToB = false;
      while (Date.now() < switchDeadline) {
        const st = await page.evaluate(async () => {
          const inv = (window as unknown as {
            __TAURI_INTERNALS__: { invoke: (cmd: string) => Promise<Record<string, unknown>> };
          }).__TAURI_INTERNALS__.invoke;
          return await inv("get_status");
        });
        if (st.state === "connected" && st.activeProfileName === "Upstream-B") {
          switchedToB = true;
          break;
        }
        await sleep(150);
      }
      assert(switchedToB, "Timed out waiting for live hot-reload switch to Upstream-B");

      // Verify zero-downtime hot-reload: SAME mihomo.exe PID and ZERO extra ProxiFyre restarts!
      const mihomoPidAfterHotReload = findIsolatedMihomoPid(tempRoot);
      assert(
        mihomoPidAfterHotReload === mihomoPidBeforeHotReload,
        `mihomo.exe was killed/respawned during live hot-reload! before=${mihomoPidBeforeHotReload}, after=${mihomoPidAfterHotReload}`
      );
      const applyCountAfterHotReload = (
        readMockServiceState(mockSvcStatePath).recordedRequests ?? []
      ).filter((r) => r === "ApplyInterceptorConfig").length;
      assert(
        applyCountAfterHotReload === applyCountBeforeHotReload,
        `ProxiFyre ApplyInterceptorConfig ran during RU toggle / server switch! before=${applyCountBeforeHotReload}, after=${applyCountAfterHotReload}`
      );

      const resB = await httpGetViaProxy(
        testStandardPort,
        `http://e2e-proxy.lark.test:${echo.port}/echo?via=B`
      );
      assert(resB.statusCode === 200, `Request after switch to Upstream-B failed (${resB.statusCode})`);
      assert(
        socksB.stats.proxiedConnections >= 1,
        `Upstream-B received 0 connections after live switch! stats=${JSON.stringify(socksB.stats)}`
      );

      // Delay ping test button on Servers tab
      await page.getByRole("button", { name: "Тест пинга", exact: true }).click();
      await page.waitForFunction(
        () => {
          const m = document.body.innerText.match(/(\d+)\s*ms/i);
          return m !== null && Number(m[1]) < 1500;
        },
        undefined,
        { timeout: 10_000 }
      );

      // Live Connections tab + "Закрыть все"
      const slowReqPromise = httpGetViaProxy(
        testStandardPort,
        `http://e2e-proxy.lark.test:${echo.port}/slow-stream`,
        10_000
      ).catch(() => null);
      await sleep(300);
      await page.locator('nav[aria-label="Навигация"]').getByRole("button", { name: /^Соединения/ }).click();
      await page.getByText("e2e-proxy.lark.test").first().waitFor({ state: "visible", timeout: 6_000 });
      await page.getByRole("button", { name: "Закрыть все", exact: true }).click();
      await slowReqPromise;
      await assertHealthyUi("Connections tab");
    });

    // 9. Per-App Rule + Transient WFP Reload Shield + Kill-Switch + TCP-Only Live Pipe RPCs + Cleanup!
    await runStep("Per-App + transient WFP shield + Kill-Switch + TCP-Only RPCs & disconnect cleanup", async () => {
      await page.locator('nav[aria-label="Навигация"]').getByRole("button", { name: /^Приложения/ }).click();
      // Wait for initial live Windows process scan to settle so the list does not shift mid-click
      await page.waitForFunction(
        () => document.querySelectorAll('button[role="switch"]').length >= 3,
        undefined,
        { timeout: 10_000 }
      );
      const cmdRow = page
        .locator("div", { hasText: "E2E Cmd Rule" })
        .filter({ has: page.getByRole("button", { name: "Kill-Switch", exact: true }) })
        .last();
      await cmdRow.waitFor({ state: "visible", timeout: 8_000 });

      const mihomoPidBeforeAppChange = findIsolatedMihomoPid(tempRoot);
      const ksEventsBeforeAppChange = (
        readMockServiceState(mockSvcStatePath).ksEvents ?? []
      ).length;

      // 9a. Enable regular VPN (WITHOUT Kill-Switch) while connected -> must hot-reload mihomo
      // AND engage transient WFP reload shield (`transientTargets` containing cmd.exe) across ProxiFyre reload!
      const cmdVpnSwitch = page.getByRole("switch", { name: "VPN для E2E Cmd Rule" });
      await cmdVpnSwitch.click();
      await page.waitForFunction(
        () => {
          const sw = document.querySelector('button[aria-label="VPN для E2E Cmd Rule"]');
          return sw?.getAttribute("aria-checked") === "true" && !(sw as HTMLButtonElement).disabled;
        },
        undefined,
        { timeout: 10_000 }
      );
      const stdAppDeadline = Date.now() + 8_000;
      let yamlStdApp = "";
      while (Date.now() < stdAppDeadline) {
        yamlStdApp = fs.readFileSync(mihomoYamlPath, "utf8");
        if (yamlStdApp.includes("vpn-app-standard") && yamlStdApp.includes("app:e2e-cmd-app")) {
          break;
        }
        await sleep(150);
      }
      assert(
        yamlStdApp.includes("vpn-app-standard") && yamlStdApp.includes("app:e2e-cmd-app"),
        "mihomo.yaml missing vpn-app-standard for enabled regular app"
      );
      assert(
        findIsolatedMihomoPid(tempRoot) === mihomoPidBeforeAppChange,
        "mihomo.exe was killed/respawned when enabling an app rule while connected!"
      );
      const newKsEvents = (
        readMockServiceState(mockSvcStatePath).ksEvents ?? []
      ).slice(ksEventsBeforeAppChange);
      const sawTransientShield = newKsEvents.some(
        (ev) =>
          ev.blockActive === true &&
          ev.transientTargetsCount >= 1 &&
          (ev.transientPaths ?? []).some((p) => p.toLowerCase().endsWith("\\cmd.exe"))
      );
      const sawShieldRelease = newKsEvents.some(
        (ev) => ev.blockActive === false && ev.transientTargetsCount === 0
      );
      assert(
        sawTransientShield && sawShieldRelease,
        `Expected transient WFP reload shield engage+release for non-KS app, got ksEvents=${JSON.stringify(newKsEvents)}`
      );

      // 9b. Now enable Kill-Switch + TCP-only while connected!
      const ksBtn = cmdRow.getByRole("button", { name: "Kill-Switch", exact: true });
      const tcpBtn = cmdRow.getByRole("button", { name: "TCP", exact: true });
      await ksBtn.click();
      await page.waitForFunction(
        () => {
          const sw = document.querySelector('button[aria-label="VPN для E2E Cmd Rule"]');
          return sw?.getAttribute("aria-checked") === "true" && !(sw as HTMLButtonElement).disabled;
        },
        undefined,
        { timeout: 10_000 }
      );
      await tcpBtn.click();

      // Verify runtime/mihomo.yaml has vpn-app-strict + per-app UDP reject rule (poll up to 8s for live reload)!
      const yamlDeadline = Date.now() + 8_000;
      let yamlApp = "";
      while (Date.now() < yamlDeadline) {
        yamlApp = fs.readFileSync(mihomoYamlPath, "utf8");
        if (
          yamlApp.includes("vpn-app-strict") &&
          yamlApp.includes("AND,((IN-USER,app:e2e-cmd-app),(NETWORK,UDP)),REJECT")
        ) {
          break;
        }
        await sleep(150);
      }
      if (
        !yamlApp.includes("vpn-app-strict") ||
        !yamlApp.includes("AND,((IN-USER,app:e2e-cmd-app),(NETWORK,UDP)),REJECT")
      ) {
        const dbgStatus = await page.evaluate(async () => {
          const inv = (window as unknown as {
            __TAURI_INTERNALS__: { invoke: (cmd: string) => Promise<unknown> };
          }).__TAURI_INTERNALS__.invoke;
          return {
            status: await inv("get_status"),
            rules: await inv("list_app_rules"),
          };
        });
        assert(
          false,
          `mihomo.yaml missing vpn-app-strict/tcp_only! dbg=${JSON.stringify(dbgStatus)}`
        );
      }
      void cmdVpnSwitch;

      // Verify Dashboard reflects Приложений: 1 + Kill-Switch badge
      await page.locator('nav[aria-label="Навигация"]').getByRole("button", { name: /^Главная/ }).click();
      await page.getByText("Приложений: 1").waitFor({ state: "visible", timeout: 6_000 });
      await page.getByText("Kill-Switch", { exact: true }).waitFor({ state: "visible", timeout: 6_000 });

      // Disconnect -> speed/totals reset to 0 B/s & 0 B, StopInterceptor + SetKillSwitchState recorded
      await page.getByRole("button", { name: "Отключить VPN", exact: true }).click();
      await page.getByText("Отключено", { exact: true }).waitFor({ state: "visible", timeout: 10_000 });
      await page.waitForFunction(
        () => {
          const text = document.body.innerText;
          return text.includes("0 B/s") && text.includes("0 B");
        },
        undefined,
        { timeout: 5_000 }
      );
      await sleep(200);

      // Disable cmd rule while DISCONNECTED -> Kill-Switch WFP block & badge MUST clear!
      await page.locator('nav[aria-label="Навигация"]').getByRole("button", { name: /^Приложения/ }).click();
      const cmdSwitch = page.getByRole("switch", { name: "VPN для E2E Cmd Rule" });
      await cmdSwitch.click();

      await page.locator('nav[aria-label="Навигация"]').getByRole("button", { name: /^Главная/ }).click();
      await page.getByText("Приложений: 0").waitFor({ state: "visible", timeout: 6_000 });
      await page.waitForFunction(
        () => !document.body.innerText.includes("Kill-Switch"),
        undefined,
        { timeout: 6_000 }
      );

      // Wait for CSS transition to settle before capturing final screenshot
      await sleep(300);
      const tag = opts.expectModuleTab ? "local" : "base";
      await page.screenshot({
        path: path.join(opts.screenshotsDir, `e2e-${tag}-pass.png`),
      });
      await assertHealthyUi("Final disconnect & KS cleanup");
    });

    // 10. Folder-scope sibling detection (+1 .exe) & one-click ExactPath -> PathPrefix merge
    await runStep("Apps tab: sibling .exe detection (+1 .exe) & one-click folder expand/merge", async () => {
      await page.locator('nav[aria-label="Навигация"]').getByRole("button", { name: /^Приложения/ }).click();
      await page.getByRole("heading", { name: "Приложения", exact: true }).waitFor({ state: "visible" });

      const ideRow = page
        .locator("div", { hasText: "E2E IDE Shell" })
        .filter({ has: page.getByRole("button", { name: "Kill-Switch", exact: true }) })
        .last();
      await ideRow.waitFor({ state: "visible", timeout: 8_000 });
      await page.getByText("E2E IDE Worker", { exact: true }).waitFor({ state: "visible", timeout: 5_000 });

      // Enable Kill-Switch on single-file ExactPath -> warning button "+1 .exe" MUST appear for sibling worker.exe!
      await ideRow.getByRole("button", { name: "Kill-Switch", exact: true }).click();
      const expandBtn = ideRow.getByRole("button", { name: "+1 .exe", exact: true });
      await expandBtn.waitFor({ state: "visible", timeout: 8_000 });

      // Click "+1 .exe" -> expands E2E IDE Shell to PathPrefix(MyTestIDE) and absorbs E2E IDE Worker!
      await expandBtn.click();
      await page.getByText("E2E IDE Worker", { exact: true }).waitFor({ state: "hidden", timeout: 8_000 });

      const rulesAfterExpand = await page.evaluate(async () => {
        const inv = (window as unknown as {
          __TAURI_INTERNALS__: { invoke: (cmd: string) => Promise<Array<Record<string, unknown>>> };
        }).__TAURI_INTERNALS__.invoke;
        return await inv("list_app_rules");
      });
      const mergedShell = rulesAfterExpand.find((r) => r.id === "e2e-ide-shell") as
        | { target?: { kind?: string; prefix?: string }; killSwitch?: boolean; enabled?: boolean }
        | undefined;
      const leftoverWorker = rulesAfterExpand.find((r) => r.id === "e2e-ide-worker");
      assert(
        mergedShell !== undefined &&
          mergedShell.target?.kind === "pathPrefix" &&
          (mergedShell.target?.prefix ?? "").toLowerCase() === syntheticIdeDir.toLowerCase() &&
          mergedShell.killSwitch === true &&
          mergedShell.enabled === true,
        `Folder expand did not produce expected PathPrefix rule: ${JSON.stringify(mergedShell)}`
      );
      assert(
        leftoverWorker === undefined,
        `Duplicate child rule e2e-ide-worker was not absorbed during folder expand!`
      );

      // Clean up by disabling VPN on E2E IDE Shell so disconnected Kill-Switch releases cleanly
      const ideVpnSwitch = page.getByRole("switch", { name: "VPN для E2E IDE Shell" });
      await ideVpnSwitch.click();
      await page.waitForFunction(
        () =>
          document
            .querySelector('button[aria-label="VPN для E2E IDE Shell"]')
            ?.getAttribute("aria-checked") === "false",
        undefined,
        { timeout: 8_000 }
      );
      const ksReleaseDeadline = Date.now() + 6_000;
      while (Date.now() < ksReleaseDeadline) {
        if (readMockServiceState(mockSvcStatePath).wfpDynamicActive === false) break;
        await sleep(150);
      }
      await assertHealthyUi("Folder expand & merge");
    });

    // 11. Audit Real Named Pipe RPCs, mihomo.log Health & Zero Host Mutations
    await runStep("Verify Named Pipe RPC log, mihomo.log (0 errors) & zero host side effects", async () => {
      const stateJson = readMockServiceState(mockSvcStatePath);
      const reqs: string[] = stateJson.recordedRequests ?? [];
      for (const expected of [
        "HealthCheck",
        "ApplyInterceptorConfig",
        "SetKillSwitchState",
        "StopInterceptor",
      ]) {
        assert(
          reqs.includes(expected),
          `Expected Named Pipe RPC '${expected}' to be recorded, got: ${JSON.stringify(reqs)}`
        );
      }
      assert(
        stateJson.wfpDynamicActive === false,
        "Expected wfpDynamicActive=false after disabling Kill-Switch while disconnected"
      );
      assert(
        stateJson.proxifyreRunning === false,
        "Expected proxifyreRunning=false after disconnect"
      );

      assert(fs.existsSync(mihomoLogPath), `runtime/mihomo.log was not created at ${mihomoLogPath}`);
      const mihomoLog = fs.readFileSync(mihomoLogPath, "utf8");
      assert(mihomoLog.trim().length > 0, "runtime/mihomo.log is empty");
      for (const badPattern of [
        "level=error",
        "level=fatal",
        "listen err:",
        "Start DNS server error",
      ]) {
        assert(
          !mihomoLog.includes(badPattern),
          `runtime/mihomo.log contains '${badPattern}':\n${mihomoLog.slice(0, 2000)}`
        );
      }

      const hostAfter = snapshotHostState();
      assert(
        hostBefore.proxyEnable === hostAfter.proxyEnable &&
          hostBefore.proxyServer === hostAfter.proxyServer,
        `Host Windows System Proxy was modified! Before=${JSON.stringify(hostBefore)} After=${JSON.stringify(hostAfter)}`
      );
      assert(
        hostBefore.runLark === hostAfter.runLark,
        `Host Autostart registry was modified! Before=${hostBefore.runLark} After=${hostAfter.runLark}`
      );
      assert(
        consoleErrors.length === 0,
        `Console error(s) captured during E2E: ${consoleErrors.join(" | ")}`
      );
    });

    console.log(
      `\nALL 11 E2E SCENARIOS PASSED (${opts.expectModuleTab ? "local-modules" : "base"}) — A:${socksA.stats.proxiedConnections} reqs, B:${socksB.stats.proxiedConnections} reqs, 0 mihomo errors, 0 host mutations!\n`
    );
  } catch (err) {
    if (activePage) {
      try {
        const failPath = path.join(
          opts.screenshotsDir,
          `e2e-${opts.expectModuleTab ? "local" : "base"}-FAIL.png`
        );
        await activePage.screenshot({ path: failPath });
        console.error(`Failure screenshot saved: ${failPath}`);
      } catch {
        // ignore
      }
    }
    throw err;
  } finally {
    if (browser) {
      await browser.close().catch(() => {});
    }
    killProcessTree(larkProc);
    killProcessTree(serviceProc);
    if (socksServerA) socksServerA.close();
    if (socksServerB) socksServerB.close();
    if (echoServer) echoServer.close();
    await sleep(300);
    if (!opts.keepTemp) {
      try {
        fs.rmSync(tempRoot, { recursive: true, force: true });
      } catch {
        // ignore
      }
    }
  }
}

main().catch((err) => {
  console.error("\nE2E FAILED:", err instanceof Error ? err.message : err);
  process.exit(1);
});
