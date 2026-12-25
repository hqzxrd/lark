import fs from "node:fs";
import path from "node:path";
import type { Page } from "playwright-core";
import type { CliOptions, MockServiceStateSnapshot } from "./types";

export function parseArgs(argv: string[]): CliOptions {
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

export function assert(cond: unknown, message: string): asserts cond {
  if (!cond) {
    throw new Error(`ASSERTION FAILED: ${message}`);
  }
}

export function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function runStep(name: string, fn: () => Promise<void>): Promise<void> {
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

export function readMockServiceState(statePath: string): MockServiceStateSnapshot {
  return JSON.parse(fs.readFileSync(statePath, "utf8")) as MockServiceStateSnapshot;
}

export async function invokeTauriCommand<T>(page: Page, command: string): Promise<T> {
  return (await page.evaluate(async (cmd) => {
    const win = window as unknown as {
      __TAURI_INTERNALS__: {
        invoke: (name: string) => Promise<unknown>;
      };
    };
    return await win.__TAURI_INTERNALS__.invoke(cmd);
  }, command)) as T;
}

export async function pollUntil(
  predicate: () => boolean | Promise<boolean>,
  timeoutMs: number,
  intervalMs = 150,
): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await predicate()) return true;
    await sleep(intervalMs);
  }
  return false;
}
