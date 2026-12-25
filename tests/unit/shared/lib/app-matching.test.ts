import { describe, expect, test } from "bun:test";
import type { AppRule, AppTarget, RunningProcessInfo } from "@/shared/api/types";
import {
  collectActivePidsForRule,
  getMsixPackageFamilyName,
  getRuleBusyKey,
  normalizeWinPath,
  ruleMatchesProcess,
  safeTargetSummary,
  wildcardMatchesPath,
} from "@/shared/lib/app-matching";

function makeProcess(overrides: Partial<RunningProcessInfo> = {}): RunningProcessInfo {
  const executablePath = overrides.executablePath ?? "C:\\Apps\\Demo\\demo.exe";
  return {
    pid: 1000,
    name: "demo.exe",
    displayName: "Demo",
    executablePath,
    suggestedTarget: { kind: "exactPath", path: executablePath },
    packageFamilyName: null,
    iconDataUrl: null,
    hasActiveSockets: false,
    isElevatedOrProtected: false,
    ...overrides,
  };
}

function makeRule(target: AppTarget, overrides: Partial<AppRule> = {}): AppRule {
  return {
    id: "rule-1",
    displayName: "Demo Rule",
    target,
    enabled: true,
    killSwitch: false,
    killSwitchPersistent: false,
    tcpOnly: false,
    pinned: false,
    iconDataUrl: null,
    ...overrides,
  };
}

describe("normalizeWinPath", () => {
  test("lowercases, converts slashes, trims whitespace and trailing backslashes", () => {
    expect(normalizeWinPath("  C:/Apps/Foo/Bar///  ")).toBe("c:\\apps\\foo\\bar");
    expect(normalizeWinPath("C:\\Apps\\Foo\\")).toBe("c:\\apps\\foo");
  });

  test("returns empty string for non-string inputs", () => {
    expect(normalizeWinPath(null)).toBe("");
    expect(normalizeWinPath(undefined)).toBe("");
    expect(normalizeWinPath(42)).toBe("");
  });
});

describe("getMsixPackageFamilyName and safeTargetSummary", () => {
  test("extracts trimmed family name only for msix targets", () => {
    expect(
      getMsixPackageFamilyName({
        kind: "msixPackageFamily",
        packageFamilyName: "  Example.App_12345  ",
        extraDataPrefixes: [],
      }),
    ).toBe("Example.App_12345");
    expect(
      getMsixPackageFamilyName({
        kind: "exactPath",
        path: "C:\\Apps\\Demo.exe",
      }),
    ).toBe("");
    expect(getMsixPackageFamilyName(null)).toBe("");
  });

  test("formats summaries safely including nullish inputs", () => {
    expect(safeTargetSummary(null)).toBe("");
    expect(safeTargetSummary(undefined)).toBe("");
    expect(
      safeTargetSummary({
        kind: "msixPackageFamily",
        packageFamilyName: "  Example.App_12345  ",
        extraDataPrefixes: [],
      }),
    ).toBe("Example.App_12345");
    expect(
      safeTargetSummary({
        kind: "pathPrefix",
        prefix: "C:\\Apps\\Demo",
      }),
    ).toBe("C:\\Apps\\Demo*");
  });
});

describe("getRuleBusyKey", () => {
  test("uses canonical target key and falls back to rule id when target is empty", () => {
    expect(getRuleBusyKey(makeRule({ kind: "exactPath", path: "C:/Apps/Demo/App.exe" }))).toBe(
      "exact:c:\\apps\\demo\\app.exe",
    );
    expect(getRuleBusyKey(makeRule({ kind: "exactPath", path: "   " }, { id: "r9" }))).toBe("rule:r9");
  });
});

describe("wildcardMatchesPath", () => {
  test("matches glob wildcards case-insensitively with slash normalization", () => {
    expect(wildcardMatchesPath("C:/Apps/*/bin/app?.exe", "c:\\apps\\suite\\bin\\app2.EXE")).toBe(true);
    expect(wildcardMatchesPath("C:\\Apps\\*\\app.exe", "C:\\Apps\\Suite\\other.exe")).toBe(false);
  });

  test("escapes regex metacharacters in literal path segments", () => {
    expect(
      wildcardMatchesPath("C:\\Program Files (x86)\\Demo+\\app.exe", "C:\\Program Files (x86)\\Demo+\\app.exe"),
    ).toBe(true);
    expect(
      wildcardMatchesPath("C:\\Program Files (x86)\\Demo+\\app.exe", "C:\\Program Files (x86)\\Demooo\\appXexe"),
    ).toBe(false);
  });

  test("returns false for empty pattern or path", () => {
    expect(wildcardMatchesPath("", "C:\\Apps\\Demo.exe")).toBe(false);
    expect(wildcardMatchesPath("C:\\Apps\\*", "")).toBe(false);
  });
});

describe("ruleMatchesProcess", () => {
  test("matches exactPath ignoring case and slash style", () => {
    const rule = makeRule({
      kind: "exactPath",
      path: "C:/Apps/Foo/App.exe",
    });
    expect(ruleMatchesProcess(rule, makeProcess({ executablePath: "c:\\apps\\foo\\app.EXE" }))).toBe(true);
    expect(ruleMatchesProcess(rule, makeProcess({ executablePath: "c:\\apps\\foo\\other.exe" }))).toBe(false);
  });

  test("enforces directory boundary for pathPrefix", () => {
    const rule = makeRule({
      kind: "pathPrefix",
      prefix: "C:\\Apps\\Foo\\",
    });
    expect(ruleMatchesProcess(rule, makeProcess({ executablePath: "C:\\Apps\\Foo\\sub\\app.exe" }))).toBe(true);
    expect(ruleMatchesProcess(rule, makeProcess({ executablePath: "C:\\Apps\\FooBar\\app.exe" }))).toBe(false);
    expect(ruleMatchesProcess(rule, makeProcess({ executablePath: "C:/Apps/Foo" }))).toBe(true);
  });

  test("matches wildcardPattern targets", () => {
    const rule = makeRule({
      kind: "wildcardPattern",
      pattern: "C:\\Apps\\Client-*\\client.exe",
    });
    expect(ruleMatchesProcess(rule, makeProcess({ executablePath: "C:\\Apps\\Client-Beta\\client.exe" }))).toBe(true);
    expect(ruleMatchesProcess(rule, makeProcess({ executablePath: "C:\\Apps\\Client-Beta\\updater.exe" }))).toBe(false);
  });

  test("matches msixPackageFamily by PFN or extraDataPrefixes with boundary check", () => {
    const rule = makeRule({
      kind: "msixPackageFamily",
      packageFamilyName: "Example.Chat_abcd1234",
      extraDataPrefixes: ["C:\\Apps\\ExampleData"],
    });
    expect(
      ruleMatchesProcess(
        rule,
        makeProcess({
          executablePath: "C:\\Program Files\\WindowsApps\\Chat\\chat.exe",
          packageFamilyName: "  example.chat_abcd1234  ",
        }),
      ),
    ).toBe(true);
    expect(
      ruleMatchesProcess(
        rule,
        makeProcess({
          executablePath: "C:\\Apps\\ExampleData\\helper.exe",
          packageFamilyName: null,
        }),
      ),
    ).toBe(true);
    expect(
      ruleMatchesProcess(
        rule,
        makeProcess({
          executablePath: "C:\\Apps\\ExampleDataExtra\\helper.exe",
          packageFamilyName: null,
        }),
      ),
    ).toBe(false);
  });

  test("respects matchSuggestedTarget option", () => {
    const rule = makeRule({
      kind: "msixPackageFamily",
      packageFamilyName: "Example.Suggested_12345",
      extraDataPrefixes: [],
    });
    const proc = makeProcess({
      executablePath: "C:\\Apps\\Other\\app.exe",
      packageFamilyName: null,
      suggestedTarget: {
        kind: "msixPackageFamily",
        packageFamilyName: "example.suggested_12345",
        extraDataPrefixes: [],
      },
    });
    expect(ruleMatchesProcess(rule, proc)).toBe(true);
    expect(ruleMatchesProcess(rule, proc, { matchSuggestedTarget: false })).toBe(false);
  });
});

describe("collectActivePidsForRule", () => {
  test("collects only matching processes with active sockets", () => {
    const rule = makeRule({ kind: "pathPrefix", prefix: "C:\\Apps\\Suite" });
    const processes = [
      makeProcess({
        pid: 101,
        executablePath: "C:\\Apps\\Suite\\main.exe",
        hasActiveSockets: true,
      }),
      makeProcess({
        pid: 102,
        executablePath: "C:\\Apps\\Suite\\idle.exe",
        hasActiveSockets: false,
      }),
      makeProcess({
        pid: 103,
        executablePath: "C:\\Apps\\Suite\\worker.exe",
        hasActiveSockets: true,
      }),
      makeProcess({
        pid: 104,
        executablePath: "C:\\Apps\\SuiteOther\\main.exe",
        hasActiveSockets: true,
      }),
    ];

    expect(Array.from(collectActivePidsForRule(rule, processes))).toEqual([101, 103]);
  });
});
