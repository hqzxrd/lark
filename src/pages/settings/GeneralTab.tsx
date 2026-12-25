/**
 * General settings tab for portable config path, startup behavior, tray minimization, and theme.
 */

import { Monitor, Moon, type Icon as PhosphorIcon, Sun } from "@phosphor-icons/react";
import { useConfig, useVpn } from "@/app/runtime";
import type { ThemeMode } from "@/shared/api/types";
import { cn } from "@/shared/lib/format";
import { Badge } from "@/shared/ui/Badge";
import { SettingsRow } from "@/shared/ui/SettingsRow";
import { SettingsSection } from "@/shared/ui/SettingsSection";
import { Switch } from "@/shared/ui/Switch";
import { Tooltip } from "@/shared/ui/Tooltip";

const THEME_OPTIONS: ReadonlyArray<{
  id: ThemeMode;
  label: string;
  icon: PhosphorIcon;
}> = [
  { id: "system", label: "Система", icon: Monitor },
  { id: "dark", label: "Тёмная", icon: Moon },
  { id: "light", label: "Светлая", icon: Sun },
];

export function GeneralTab() {
  const { status } = useVpn();
  const { settings, updateSettings } = useConfig();

  return (
    <SettingsSection>
      <SettingsRow
        label="Папка конфигурации"
        labelClassName="whitespace-nowrap"
        tooltip="Портативная папка хранения settings.json, profiles, apps.json и rules.json"
        tooltipClassName="shrink-0"
      >
        <div className="flex min-w-0 items-center gap-2">
          <span className="max-w-[360px] truncate font-mono text-[11.5px] text-[var(--text-secondary)]">
            {status.portableDir || "./config"}
          </span>
          <Tooltip
            content={
              status.portableWritable
                ? "Доступ на запись в портативную папку подтверждён"
                : "Нет прав записи в портативную папку"
            }
          >
            <Badge tone={status.portableWritable ? "ok" : "danger"}>
              {status.portableWritable ? "Запись OK" : "Только чтение"}
            </Badge>
          </Tooltip>
        </div>
      </SettingsRow>

      <SettingsRow label="Автозапуск с Windows">
        <Switch
          checked={settings.autostart}
          onChange={(autostart) => void updateSettings({ autostart })}
          size="sm"
          tone="accent"
          ariaLabel="Автозапуск с Windows"
        />
      </SettingsRow>

      <SettingsRow label="Сворачивать в трей">
        <Switch
          checked={settings.minimizeToTray}
          onChange={(minimizeToTray) => void updateSettings({ minimizeToTray })}
          size="sm"
          tone="accent"
          ariaLabel="Сворачивать в трей"
        />
      </SettingsRow>

      <SettingsRow label="Тема">
        <div className="flex items-center rounded-lg border border-[var(--border)] bg-[var(--surface-subtle)] p-0.5">
          {THEME_OPTIONS.map((item) => {
            const Icon = item.icon;
            const active = settings.theme === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => void updateSettings({ theme: item.id })}
                className={cn(
                  "inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-[11.5px] font-medium transition-colors cursor-pointer",
                  active
                    ? "bg-[var(--surface)] text-[var(--text-primary)] shadow-xs"
                    : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]",
                )}
              >
                <Icon weight="duotone" className="h-3.5 w-3.5" />
                {item.label}
              </button>
            );
          })}
        </div>
      </SettingsRow>
    </SettingsSection>
  );
}
