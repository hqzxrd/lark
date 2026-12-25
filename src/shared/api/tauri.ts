/**
 * Typed frontend IPC client wrapping Tauri `invoke` with automatic dev-mode `MockLarkBackend` fallback.
 * All commands share declarative `noArg`/`command` builders so names and signatures never drift.
 */

import { invoke } from "@tauri-apps/api/core";
import { TAURI_COMMANDS } from "./constants";
import { getMockBackend, type MockLarkBackend } from "./mock";
import { isTauriRuntime } from "./runtime";
import type { RuntimeStatus } from "./types";

export {
  IMPORT_FILE_SIZE_ERROR,
  MAX_IMPORT_FILE_BYTES,
  pickExecutableFile,
  pickFolder,
  pickImportFileContent,
} from "./dialogs";
export {
  subscribeApplying,
  subscribeComponentProgress,
  subscribeConnections,
  subscribeLatencies,
  subscribeStatus,
  subscribeTraffic,
} from "./events";
export { isTauriRuntime } from "./runtime";

type CommandKey = keyof typeof TAURI_COMMANDS;
type MockCommandKey = CommandKey & keyof MockLarkBackend;
type ZeroArgCommandKey = {
  [K in MockCommandKey]: MockLarkBackend[K] extends () => Promise<unknown> ? K : never;
}[MockCommandKey];

function invokeOrMock<T>(
  cmd: (typeof TAURI_COMMANDS)[CommandKey],
  args: Record<string, unknown> | undefined,
  fallback: (mock: MockLarkBackend) => Promise<T>,
): Promise<T> {
  if (import.meta.env.DEV && !isTauriRuntime()) {
    return fallback(getMockBackend());
  }
  return invoke<T>(cmd, args);
}

function noArg<K extends ZeroArgCommandKey>(key: K): MockLarkBackend[K] {
  return (() =>
    invokeOrMock(TAURI_COMMANDS[key], undefined, (mock) =>
      (mock[key] as () => Promise<unknown>).call(mock),
    )) as MockLarkBackend[K];
}

function command<K extends MockCommandKey>(
  key: K,
  mapArgs: (...args: Parameters<MockLarkBackend[K]>) => Record<string, unknown>,
): MockLarkBackend[K] {
  return ((...args: Parameters<MockLarkBackend[K]>) =>
    invokeOrMock(TAURI_COMMANDS[key], mapArgs(...args), (mock) => {
      const fn = mock[key] as (...a: Parameters<MockLarkBackend[K]>) => Promise<unknown>;
      return fn.apply(mock, args);
    })) as MockLarkBackend[K];
}

export const larkApi = {
  getStatus: noArg("getStatus"),
  connectVpn: noArg("connectVpn"),
  disconnectVpn: noArg("disconnectVpn"),
  listProfiles: noArg("listProfiles"),
  testAllDelays: noArg("testAllDelays"),
  listRunningApps: noArg("listRunningApps"),
  listAppRules: noArg("listAppRules"),
  inspectAppFolderScopes: noArg("inspectAppFolderScopes"),
  listNetworkRules: noArg("listNetworkRules"),
  getSettings: noArg("getSettings"),
  listConnections: noArg("listConnections"),
  closeAllConnections: noArg("closeAllConnections"),
  getLogs: noArg("getLogs"),
  getServiceStatus: noArg("getServiceStatus"),
  installService: noArg("installService"),
  uninstallService: noArg("uninstallService"),
  runUdpDiagnostics: noArg("runUdpDiagnostics"),
  checkComponentUpdates: noArg("checkComponentUpdates"),
  updateMihomoComponent: noArg("updateMihomoComponent"),
  updateProxifyreComponent: noArg("updateProxifyreComponent"),
  updateGeodbComponent: noArg("updateGeodbComponent"),

  switchProfile: command("switchProfile", (profileId) => ({ profileId })),
  importProfiles: command("importProfiles", (input) => ({ input })),
  saveProfile: command("saveProfile", (profile) => ({ profile })),
  profileToYaml: command("profileToYaml", (profileId) => ({ profileId })),
  updateProfileYaml: command("updateProfileYaml", (profileId, yaml) => ({ profileId, yaml })),
  deleteProfile: command("deleteProfile", (profileId) => ({ profileId })),
  testProfileDelay: command("testProfileDelay", (profileId) => ({ profileId })),
  saveAppRule: command("saveAppRule", (rule) => ({ rule })),
  deleteAppRule: command("deleteAppRule", (appId) => ({ appId })),
  createAppRuleFromPath: command("createAppRuleFromPath", (path, isFolder) => ({ path, isFolder })),
  expandAppRuleToFolder: command("expandAppRuleToFolder", (appId, folderPath) => ({ appId, folderPath })),
  saveNetworkRule: command("saveNetworkRule", (rule) => ({ rule })),
  deleteNetworkRule: command("deleteNetworkRule", (ruleId) => ({ ruleId })),
  updateSettings: command("updateSettings", (settings) => ({ settings })),
  closeConnection: command("closeConnection", (id) => ({ id })),

  disableSystemProxy: () =>
    invokeOrMock<RuntimeStatus>(TAURI_COMMANDS.disableSystemProxy, undefined, (m) => m.getStatus()),
  disableUdpOffload: () =>
    invokeOrMock<RuntimeStatus>(TAURI_COMMANDS.disableUdpOffload, undefined, (m) => m.getStatus()),
};
