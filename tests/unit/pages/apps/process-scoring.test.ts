import { describe, expect, test } from "bun:test";
import { filterMergedApps, mergeProcessesAndRules } from "@/pages/apps/process-scoring";
import type { AppRule, AppTarget, RunningProcessInfo } from "@/shared/api/types";

function makeProcess(overrides: Partial<RunningProcessInfo> = {}): RunningProcessInfo {
  const executablePath = overrides.executablePath ?? "C:\\Apps\\Suite\\suite.exe";
  return {
    pid: 1000,
    name: "suite.exe",
    displayName: "Suite",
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
    displayName: "Rule App",
    target,
    enabled: false,
    killSwitch: false,
    killSwitchPersistent: false,
    tcpOnly: false,
    pinned: false,
    iconDataUrl: null,
    ...overrides,
  };
}

describe("mergeProcessesAndRules", () => {
  test("selects primary executable over helper processes and aggregates runtime flags", () => {
    const folder: AppTarget = { kind: "pathPrefix", prefix: "C:\\Apps\\Editor" };
    const running = [
      makeProcess({
        pid: 10,
        name: "crashpad_handler.exe",
        displayName: "Crashpad",
        executablePath: "C:\\Apps\\Editor\\crashpad_handler.exe",
        suggestedTarget: folder,
        hasActiveSockets: true,
        isElevatedOrProtected: false,
      }),
      makeProcess({
        pid: 11,
        name: "updater.exe",
        displayName: "Updater",
        executablePath: "C:\\Apps\\Editor\\updater.exe",
        suggestedTarget: folder,
        iconDataUrl: "data:image/png;base64,updater",
        isElevatedOrProtected: true,
      }),
      makeProcess({
        pid: 12,
        name: "editor.exe",
        displayName: "Example Editor",
        executablePath: "C:\\Apps\\Editor\\editor.exe",
        suggestedTarget: folder,
        iconDataUrl: null,
      }),
    ];

    const merged = mergeProcessesAndRules({
      running,
      appRules: [],
      isVpnActive: false,
      restartHintKeys: new Set(),
    });

    expect(merged).toHaveLength(1);
    expect(merged[0].displayName).toBe("Example Editor");
    expect(merged[0].primaryExecutablePath).toBe("C:\\Apps\\Editor\\editor.exe");
    expect(merged[0].hasActiveSockets).toBe(true);
    expect(merged[0].isElevatedOrProtected).toBe(true);
    expect(merged[0].iconDataUrl).toBe("data:image/png;base64,updater");
  });

  test("prefers shallower executable matching MSIX package name over nested helper", () => {
    const msix: AppTarget = {
      kind: "msixPackageFamily",
      packageFamilyName: "Example.Messenger_abcd1234",
      extraDataPrefixes: [],
    };
    const running = [
      makeProcess({
        pid: 20,
        name: "helper.exe",
        displayName: "Helper",
        executablePath: "C:\\Program Files\\WindowsApps\\Example.Messenger\\sub\\helper.exe",
        suggestedTarget: msix,
        packageFamilyName: "Example.Messenger_abcd1234",
      }),
      makeProcess({
        pid: 21,
        name: "messenger.exe",
        displayName: "Messenger",
        executablePath: "C:\\Program Files\\WindowsApps\\Example.Messenger\\messenger.exe",
        suggestedTarget: msix,
        packageFamilyName: "Example.Messenger_abcd1234",
        iconDataUrl: "data:image/png;base64,msg",
      }),
    ];

    const merged = mergeProcessesAndRules({
      running,
      appRules: [],
      isVpnActive: false,
      restartHintKeys: new Set(),
    });

    expect(merged).toHaveLength(1);
    expect(merged[0].displayName).toBe("Messenger");
    expect(merged[0].iconDataUrl).toBe("data:image/png;base64,msg");
  });

  test("keeps explicit rule icon and displayName over running process metadata", () => {
    const target: AppTarget = {
      kind: "exactPath",
      path: "C:\\Apps\\Chat\\chat.exe",
    };
    const rule = makeRule(target, {
      id: "chat-rule",
      displayName: "Custom Chat",
      enabled: true,
      iconDataUrl: "data:image/png;base64,rule-icon",
    });
    const proc = makeProcess({
      executablePath: "C:\\Apps\\Chat\\chat.exe",
      displayName: "Raw Chat",
      iconDataUrl: "data:image/png;base64,proc-icon",
    });

    const merged = mergeProcessesAndRules({
      running: [proc],
      appRules: [rule],
      isVpnActive: true,
      restartHintKeys: new Set(["exact:c:\\apps\\chat\\chat.exe"]),
    });

    expect(merged).toHaveLength(1);
    expect(merged[0].ruleId).toBe("chat-rule");
    expect(merged[0].displayName).toBe("Custom Chat");
    expect(merged[0].iconDataUrl).toBe("data:image/png;base64,rule-icon");
    expect(merged[0].needsRestart).toBe(true);
  });

  test("sets needsRestart only when VPN is active and key is hinted", () => {
    const proc = makeProcess({
      executablePath: "C:\\Apps\\Demo\\demo.exe",
    });
    const hintKeys = new Set(["exact:c:\\apps\\demo\\demo.exe"]);

    const whenInactive = mergeProcessesAndRules({
      running: [proc],
      appRules: [],
      isVpnActive: false,
      restartHintKeys: hintKeys,
    });
    const whenActive = mergeProcessesAndRules({
      running: [proc],
      appRules: [],
      isVpnActive: true,
      restartHintKeys: hintKeys,
    });

    expect(whenInactive[0].needsRestart).toBe(false);
    expect(whenActive[0].needsRestart).toBe(true);
  });

  test("picks most specific matching rule: exactPath > msixPackageFamily > wildcardPattern > pathPrefix", () => {
    const proc = makeProcess({
      executablePath: "C:\\Apps\\Suite\\bin\\app.exe",
      packageFamilyName: "Example.Suite_999",
      suggestedTarget: { kind: "pathPrefix", prefix: "C:\\Apps\\Suite" },
    });

    const prefixRule = makeRule(
      { kind: "pathPrefix", prefix: "C:\\Apps\\Suite" },
      { id: "r-prefix", displayName: "Prefix" },
    );
    const wildRule = makeRule(
      { kind: "wildcardPattern", pattern: "C:\\Apps\\Suite\\*\\app.exe" },
      { id: "r-wild", displayName: "Wildcard" },
    );
    const msixRule = makeRule(
      {
        kind: "msixPackageFamily",
        packageFamilyName: "Example.Suite_999",
        extraDataPrefixes: [],
      },
      { id: "r-msix", displayName: "MSIX" },
    );
    const exactRule = makeRule(
      { kind: "exactPath", path: "C:\\Apps\\Suite\\bin\\app.exe" },
      { id: "r-exact", displayName: "Exact" },
    );

    expect(
      mergeProcessesAndRules({
        running: [proc],
        appRules: [prefixRule, wildRule, msixRule, exactRule],
        isVpnActive: false,
        restartHintKeys: new Set(),
      })[0].ruleId,
    ).toBe("r-exact");

    expect(
      mergeProcessesAndRules({
        running: [proc],
        appRules: [prefixRule, wildRule, msixRule],
        isVpnActive: false,
        restartHintKeys: new Set(),
      })[0].ruleId,
    ).toBe("r-msix");

    expect(
      mergeProcessesAndRules({
        running: [proc],
        appRules: [prefixRule, wildRule],
        isVpnActive: false,
        restartHintKeys: new Set(),
      })[0].ruleId,
    ).toBe("r-wild");
  });

  test("prefers deeper pathPrefix when two prefix rules tie", () => {
    const proc = makeProcess({
      executablePath: "C:\\Apps\\Suite\\bin\\app.exe",
      suggestedTarget: { kind: "exactPath", path: "C:\\Apps\\Suite\\bin\\app.exe" },
    });
    const shallow = makeRule({ kind: "pathPrefix", prefix: "C:\\Apps\\Suite" }, { id: "shallow" });
    const deep = makeRule({ kind: "pathPrefix", prefix: "C:\\Apps\\Suite\\bin" }, { id: "deep" });

    const merged = mergeProcessesAndRules({
      running: [proc],
      appRules: [shallow, deep],
      isVpnActive: false,
      restartHintKeys: new Set(),
    });
    expect(merged[0].ruleId).toBe("deep");
  });

  test("merges non-running saved rules and deduplicates by target key favoring enabled", () => {
    const target: AppTarget = {
      kind: "exactPath",
      path: "C:\\Apps\\Saved\\saved.exe",
    };
    const disabledRule = makeRule(target, {
      id: "saved-off",
      displayName: "Saved Off",
      enabled: false,
      iconDataUrl: "data:image/png;base64,saved-icon",
    });
    const enabledRule = makeRule(
      { kind: "exactPath", path: "c:/apps/saved/saved.exe" },
      {
        id: "saved-on",
        displayName: "Saved On",
        enabled: true,
        killSwitch: true,
        iconDataUrl: null,
      },
    );

    const merged = mergeProcessesAndRules({
      running: [],
      appRules: [disabledRule, enabledRule],
      isVpnActive: true,
      restartHintKeys: new Set(["exact:c:\\apps\\saved\\saved.exe"]),
    });

    expect(merged).toHaveLength(1);
    expect(merged[0].ruleId).toBe("saved-on");
    expect(merged[0].enabled).toBe(true);
    expect(merged[0].killSwitch).toBe(true);
    expect(merged[0].isRunning).toBe(false);
    expect(merged[0].needsRestart).toBe(false);
    expect(merged[0].iconDataUrl).toBe("data:image/png;base64,saved-icon");
  });

  test("sorts by enabled > killSwitch > isRunning > displayName", () => {
    const merged = mergeProcessesAndRules({
      running: [
        makeProcess({
          pid: 1,
          executablePath: "C:\\Apps\\RunB\\b.exe",
          displayName: "Beta",
        }),
        makeProcess({
          pid: 2,
          executablePath: "C:\\Apps\\RunA\\a.exe",
          displayName: "Alpha",
        }),
      ],
      appRules: [
        makeRule(
          { kind: "exactPath", path: "C:\\Apps\\Idle\\idle.exe" },
          { id: "idle", displayName: "Zeta", enabled: false, killSwitch: false },
        ),
        makeRule(
          { kind: "exactPath", path: "C:\\Apps\\Ks\\ks.exe" },
          { id: "ks", displayName: "Gamma", enabled: false, killSwitch: true },
        ),
        makeRule(
          { kind: "exactPath", path: "C:\\Apps\\On\\on.exe" },
          { id: "on", displayName: "Omega", enabled: true, killSwitch: false },
        ),
      ],
      isVpnActive: false,
      restartHintKeys: new Set(),
    });

    expect(merged.map((entry) => entry.displayName)).toEqual(["Omega", "Gamma", "Alpha", "Beta", "Zeta"]);
  });
});

describe("filterMergedApps", () => {
  const entries = mergeProcessesAndRules({
    running: [
      makeProcess({
        pid: 1,
        executablePath: "C:\\Apps\\Browser\\browser.exe",
        displayName: "Sample Browser",
      }),
      makeProcess({
        pid: 2,
        executablePath: "C:\\Apps\\Media\\player.exe",
        displayName: "Media Player",
      }),
    ],
    appRules: [
      makeRule(
        { kind: "exactPath", path: "C:\\Apps\\Browser\\browser.exe" },
        { id: "b", displayName: "Sample Browser", enabled: true },
      ),
      makeRule(
        {
          kind: "msixPackageFamily",
          packageFamilyName: "Example.GuardTool_1234",
          extraDataPrefixes: [],
        },
        { id: "g", displayName: "Guard Tool", killSwitch: true },
      ),
    ],
    isVpnActive: false,
    restartHintKeys: new Set(),
  });

  test("filters by mode: all, active, running", () => {
    expect(filterMergedApps(entries, "all", "")).toHaveLength(3);
    expect(filterMergedApps(entries, "active", "").map((e) => e.displayName)).toEqual(["Sample Browser", "Guard Tool"]);
    expect(filterMergedApps(entries, "running", "").map((e) => e.displayName)).toEqual([
      "Sample Browser",
      "Media Player",
    ]);
  });

  test("matches trimmed case-insensitive query against displayName or target summary", () => {
    expect(filterMergedApps(entries, "all", "  MEDIA ").map((e) => e.displayName)).toEqual(["Media Player"]);
    expect(filterMergedApps(entries, "all", "guardtool_1234").map((e) => e.displayName)).toEqual(["Guard Tool"]);
    expect(filterMergedApps(entries, "running", "browser.exe").map((e) => e.displayName)).toEqual(["Sample Browser"]);
    expect(filterMergedApps(entries, "all", "nonexistent")).toEqual([]);
  });
});
