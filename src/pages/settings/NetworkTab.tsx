/**
 * Network settings tab controlling local proxy ports, IPv6 policy, QUIC blocking,
 * physical adapter binding, and optional Protected DNS (DoH + NRPT).
 */

import { useState } from "react";
import { useConfig, useUi } from "@/app/runtime";
import type { AppSettings, Ipv6Policy } from "@/shared/api/types";
import { Select } from "@/shared/ui/Select";
import { SettingsRow } from "@/shared/ui/SettingsRow";
import { SettingsSection } from "@/shared/ui/SettingsSection";
import { Switch } from "@/shared/ui/Switch";

type PortFieldKey = "standardPort" | "strictPort";

function validatePortChange(
  raw: string,
  currentPort: number,
  otherPort: number,
): { value: number | null; error: string | null } {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    return { value: null, error: "Порт должен быть числом от 1024 до 65535" };
  }
  const parsed = Number(trimmed);
  if (!Number.isInteger(parsed) || parsed < 1024 || parsed > 65535) {
    return { value: null, error: "Порт должен быть от 1024 до 65535" };
  }
  if (parsed === otherPort) {
    return { value: null, error: "Порты Standard и Strict должны различаться" };
  }
  return { value: parsed !== currentPort ? parsed : null, error: null };
}

function PortField({
  label,
  value,
  otherPort,
  onCommit,
  onError,
}: {
  label: string;
  value: number;
  otherPort: number;
  onCommit: (next: number) => void;
  onError: (msg: string) => void;
}) {
  const [draft, setDraft] = useState<string | null>(null);
  const displayValue = draft ?? String(value);

  const commit = () => {
    const raw = draft ?? String(value);
    const result = validatePortChange(raw, value, otherPort);
    setDraft(null);
    if (result.error) {
      onError(result.error);
      return;
    }
    if (result.value !== null) {
      onCommit(result.value);
    }
  };

  return (
    <label className="flex items-center gap-1.5 text-[11.5px] text-[var(--text-secondary)]">
      <span>{label}</span>
      <input
        type="number"
        min={1024}
        max={65535}
        value={displayValue}
        onChange={(e) => setDraft(e.target.value)}
        onBlur={commit}
        onKeyDown={(e) => {
          if (e.key === "Enter") {
            e.currentTarget.blur();
          }
        }}
        className="h-7 w-[76px] rounded-md border border-[var(--border)] bg-[var(--surface-subtle)] px-2 font-mono text-[12px] tabular-nums text-[var(--text-primary)] focus:border-[var(--border-strong)] focus:outline-none select-text"
      />
    </label>
  );
}

function LocalPortsRow({
  standardPort,
  strictPort,
  onCommit,
  onError,
}: {
  standardPort: number;
  strictPort: number;
  onCommit: (patch: Partial<AppSettings>) => void;
  onError: (msg: string) => void;
}) {
  const commitField = (field: PortFieldKey, next: number) => {
    onCommit({ [field]: next });
  };

  return (
    <SettingsRow
      label="Локальные порты"
      tooltip="Standard — mixed SOCKS5/HTTP порт с правилами маршрутизации; Strict — строго PROXY для приложений с Kill-Switch"
      wrap
    >
      <div className="flex items-center gap-2">
        <PortField
          label="Standard"
          value={standardPort}
          otherPort={strictPort}
          onCommit={(next) => commitField("standardPort", next)}
          onError={onError}
        />
        <PortField
          label="Strict"
          value={strictPort}
          otherPort={standardPort}
          onCommit={(next) => commitField("strictPort", next)}
          onError={onError}
        />
      </div>
    </SettingsRow>
  );
}

export function NetworkTab() {
  const { notify } = useUi();
  const { settings, updateSettings } = useConfig();

  return (
    <SettingsSection>
      <LocalPortsRow
        standardPort={settings.standardPort}
        strictPort={settings.strictPort}
        onCommit={(patch) => void updateSettings(patch)}
        onError={(msg) => notify(msg, "error")}
      />

      <SettingsRow
        label="Политика IPv6"
        tooltip="Защита от утечек и подвисаний IPv6, если выбранный сервер не поддерживает IPv6"
      >
        <Select
          value={settings.ipv6Policy}
          onChange={(e) =>
            void updateSettings({
              ipv6Policy: e.target.value as Ipv6Policy,
            })
          }
          aria-label="Политика IPv6"
        >
          <option value="rejectWhenUnsupported">Авто (откл. без IPv6)</option>
          <option value="enable">Разрешить</option>
          <option value="forceReject">Всегда блокировать</option>
        </Select>
      </SettingsRow>

      <SettingsRow
        label="Блокировать QUIC (UDP 443)"
        tooltip="Блокирует HTTP/3 QUIC (UDP 443), переводя браузеры на быстрый TCP HTTP/2 без потерь пакетов на MTU 1280 (голос Discord и игры не затрагиваются)"
      >
        <Switch
          checked={settings.blockQuic}
          onChange={(blockQuic) => void updateSettings({ blockQuic })}
          size="sm"
          tone="ok"
          ariaLabel="Блокировать QUIC UDP 443"
        />
      </SettingsRow>

      <SettingsRow
        label="Привязывать к физическому адаптеру"
        tooltip="Привязывает туннель mihomo и публичный прямой трафик (RU → Direct) напрямую к физическому адаптеру (Wi-Fi / Ethernet), исключая утечку в сторонние и корпоративные VPN"
      >
        <Switch
          checked={settings.bindPhysicalInterface}
          onChange={(bindPhysicalInterface) => void updateSettings({ bindPhysicalInterface })}
          size="sm"
          tone="ok"
          ariaLabel="Привязывать к физическому адаптеру"
        />
      </SettingsRow>

      <SettingsRow
        label="Защищённый DNS (DoH)"
        tooltip="Шифрует системные DNS-запросы через локальный DoH-резолвер mihomo (127.0.0.1:53 + Windows NRPT) на время подключения VPN, защищая от перехвата и DNS-заглушек провайдера (требуется lark-service)"
      >
        <Switch
          checked={settings.protectedDns}
          onChange={(protectedDns) => void updateSettings({ protectedDns })}
          size="sm"
          tone="ok"
          ariaLabel="Защищённый DNS (DoH)"
        />
      </SettingsRow>
    </SettingsSection>
  );
}
