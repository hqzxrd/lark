export const TAURI_COMMANDS = {
  getStatus: "get_status",
  connectVpn: "connect_vpn",
  disconnectVpn: "disconnect_vpn",
  switchProfile: "switch_profile",
  listProfiles: "list_profiles",
  importProfiles: "import_profiles",
  saveProfile: "save_profile",
  profileToYaml: "profile_to_yaml",
  updateProfileYaml: "update_profile_yaml",
  deleteProfile: "delete_profile",
  testProfileDelay: "test_profile_delay",
  testAllDelays: "test_all_delays",
  listRunningApps: "list_running_apps",
  listAppRules: "list_app_rules",
  saveAppRule: "save_app_rule",
  deleteAppRule: "delete_app_rule",
  createAppRuleFromPath: "create_app_rule_from_path",
  inspectAppFolderScopes: "inspect_app_folder_scopes",
  expandAppRuleToFolder: "expand_app_rule_to_folder",
  listNetworkRules: "list_network_rules",
  saveNetworkRule: "save_network_rule",
  deleteNetworkRule: "delete_network_rule",
  getSettings: "get_settings",
  updateSettings: "update_settings",
  listConnections: "list_connections",
  closeConnection: "close_connection",
  closeAllConnections: "close_all_connections",
  getLogs: "get_logs",
  getServiceStatus: "get_service_status",
  installService: "install_service",
  uninstallService: "uninstall_service",
  runUdpDiagnostics: "run_udp_diagnostics",
  disableSystemProxy: "disable_system_proxy",
  disableUdpOffload: "disable_udp_offload",
  checkComponentUpdates: "check_component_updates",
  updateMihomoComponent: "update_mihomo_component",
  updateProxifyreComponent: "update_proxifyre_component",
  updateGeodbComponent: "update_geodb_component",
} as const;

export const TAURI_EVENTS = {
  componentProgress: "lark://component-progress",
  applying: "lark://applying",
  latencies: "lark://latencies",
  status: "lark://status",
  traffic: "lark://traffic",
  connections: "lark://connections",
} as const;

export const WARNING_CODES = {
  WINDOWS_SYSTEM_PROXY_ACTIVE: "WINDOWS_SYSTEM_PROXY_ACTIVE",
  WINDOWS_UDP_OFFLOAD_ENABLED: "WINDOWS_UDP_OFFLOAD_ENABLED",
  RUNTIME_ERROR: "RUNTIME_ERROR",
  RUNTIME_DEGRADED: "RUNTIME_DEGRADED",
} as const;

export const DEFAULT_STANDARD_PORT = 10808;
export const DEFAULT_STRICT_PORT = 10809;
export const MIN_USER_PORT = 1024;
export const MAX_PORT = 65535;
