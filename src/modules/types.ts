import type { ComponentType } from "react";

export interface OptionalModule {
  id: string;
  label: string;
  /** Compact status slot rendered on the Dashboard. */
  DashboardWidget?: ComponentType;
  /** Optional section rendered inside the Rules screen. */
  RulesSection?: ComponentType;
  /** Optional section rendered inside the Settings screen. */
  SettingsSection?: ComponentType;
}
