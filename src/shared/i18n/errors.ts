/**
 * Localized Russian formatter for structured `AppErrorPayload` values and fallback errors.
 * Keeps an exhaustive compile-time map of error codes and preserves E2E-checked phrases verbatim.
 */

import type {
  AppErrorPayload,
  ErrorCategory,
  ManagedComponentId,
  NetworkRuleInvalidReason,
  PortOwner,
  PortRole,
} from "@/shared/api/generated";
import { formatComponentTitle } from "./updater";

const APP_ERROR_CODE_MAP: Record<AppErrorPayload["code"], true> = {
  PORT_BUSY: true,
  PORTS_MUST_DIFFER: true,
  NO_ACTIVE_PROFILE: true,
  PORTABLE_NOT_WRITABLE: true,
  INTERNAL_PORT_ALLOCATION_FAILED: true,
  NDISRD_NOT_ACTIVE: true,
  PROXIFYRE_NOT_ACTIVE: true,
  MIHOMO_NOT_FOUND: true,
  MIHOMO_BIND_FAILED: true,
  MIHOMO_EXITED_EARLY: true,
  MIHOMO_VERSION_TOO_OLD: true,
  WATCHDOG_MIHOMO_EXITED: true,
  WATCHDOG_INTERCEPTOR_STOPPED: true,
  SERVICE_NOT_INSTALLED: true,
  UAC_CANCELLED: true,
  SERVICE_UNAUTHORIZED_CALLER: true,
  SERVICE_PIPE_UNAVAILABLE: true,
  SERVICE_ACCESS_DENIED: true,
  PROFILE_NOT_FOUND: true,
  INVALID_PROFILE_ID: true,
  INVALID_PORT: true,
  INVALID_PORT_RANGE: true,
  UDP_DIAGNOSTICS_REQUIRES_VPN: true,
  INVALID_NETWORK_RULE: true,
  APP_FOLDER_INVALID: true,
  APP_RULE_ID_INVALID: true,
  APP_RULE_NOT_FOUND: true,
  APP_PATH_EMPTY: true,
  COMPONENT_ASSET_MISSING: true,
  GITHUB_RATE_LIMIT: true,
  UPDATER_CHECKSUM_MISSING: true,
  UPDATER_CHECKSUM_MISMATCH: true,
  INSTALLER_CANCELLED: true,
  INSTALLER_TIMED_OUT: true,
  INSTALLER_EXIT_CODE: true,
  MODULE_BLOCKED: true,
  TECHNICAL: true,
};

export function isAppErrorPayload(value: unknown): value is AppErrorPayload {
  if (typeof value !== "object" || value === null || !("code" in value)) {
    return false;
  }
  const code = (value as { code: unknown }).code;
  return typeof code === "string" && Object.hasOwn(APP_ERROR_CODE_MAP, code);
}

function formatPortRole(role: PortRole): string {
  switch (role) {
    case "standard":
      return "vpn-standard";
    case "strict":
      return "vpn-strict";
    default: {
      const _exhaustive: never = role;
      return _exhaustive;
    }
  }
}

function formatPortOwner(owner: PortOwner | null): string {
  if (!owner) return "другим процессом";
  return `процессом ${owner.processName} (PID ${owner.pid})`;
}

function formatNetworkRuleInvalidReason(reason: NetworkRuleInvalidReason, value: string | null): string {
  switch (reason) {
    case "empty":
      return "Значение правила не может быть пустым";
    case "badChars":
      return "Значение правила не может содержать запятые или переносы строк";
    case "badDomain":
      return "Укажите домен без протокола (http/https), пробелов и пути ('/')";
    case "emptySuffix":
      return "Домен или суффикс домена не может быть пустым";
    case "invalidIpv4Cidr":
      return `Некорректный IPv4 адрес или CIDR: '${value ?? ""}'`;
    case "invalidIpv6Cidr":
      return `Некорректный IPv6 адрес или CIDR: '${value ?? ""}'`;
    default: {
      const _exhaustive: never = reason;
      return _exhaustive;
    }
  }
}

function formatMissingAsset(component: ManagedComponentId): string {
  switch (component) {
    case "mihomo":
      return "Не найден Windows x64 архив в последнем релизе mihomo";
    case "proxifyre":
      return "Не найден Windows x64 установщик в последнем релизе ProxiFyre";
    case "geodb":
      return "Не найдены файлы geoip.metadb / geosite.dat в релизе";
    default: {
      const _exhaustive: never = component;
      return _exhaustive;
    }
  }
}

function formatErrorCategory(category: ErrorCategory): string {
  switch (category) {
    case "STORAGE":
      return "Ошибка хранилища";
    case "PORTABLE_NOT_WRITABLE":
      return "Папка конфигурации недоступна для записи";
    case "PROFILE_PARSE":
      return "Ошибка разбора профиля";
    case "CONFIG_GENERATION":
      return "Ошибка генерации конфигурации";
    case "MIHOMO":
      return "Ошибка ядра mihomo";
    case "INTERCEPTOR":
      return "Ошибка перехватчика";
    case "SERVICE":
      return "Ошибка системной службы";
    case "FIREWALL":
      return "Ошибка брандмауэра / Kill-Switch";
    case "PROCESS":
      return "Ошибка работы с процессами";
    case "NETWORK":
      return "Сетевая ошибка";
    case "VALIDATION":
      return "Ошибка проверки данных";
    case "NOT_FOUND":
      return "Не найдено";
    case "MODULE_BLOCKED":
      return "Подключение заблокировано политикой модуля";
    case "IO":
      return "Ошибка ввода-вывода";
    default: {
      const _exhaustive: never = category;
      return _exhaustive;
    }
  }
}

export function formatErrorPayload(payload: AppErrorPayload): string {
  switch (payload.code) {
    case "PORT_BUSY":
      return `Порт ${payload.protocol} 127.0.0.1:${payload.port} (${formatPortRole(payload.role)}) уже занят ${formatPortOwner(payload.owner)}. Закройте конфликтующий VPN/прокси-клиент или выберите другой порт в Настройках.`;
    case "PORTS_MUST_DIFFER":
      return "Порты vpn-standard и vpn-strict должны различаться";
    case "NO_ACTIVE_PROFILE":
      return "Нет доступных профилей серверов. Импортируйте профиль на вкладке «Серверы».";
    case "PORTABLE_NOT_WRITABLE":
      return payload.path
        ? `Папка конфигурации недоступна для записи (${payload.path}). Переместите папку Lark из защищённой директории.`
        : "Папка конфигурации недоступна для записи. Переместите папку Lark из защищённой директории.";
    case "INTERNAL_PORT_ALLOCATION_FAILED":
      return "Не удалось выделить свободный внутренний локальный порт для перехватчика";
    case "NDISRD_NOT_ACTIVE":
      return "Драйвер WinpkFilter (ndisrd) не запущен — per-app перехват не активен";
    case "PROXIFYRE_NOT_ACTIVE":
      return "Служба ProxiFyre не активна — per-app перехват не активен";
    case "MIHOMO_NOT_FOUND":
      return "Не найден бинарник mihomo. Установите ядро в Настройках или укажите путь вручную.";
    case "MIHOMO_BIND_FAILED":
      return `Не удалось открыть локальный порт прокси в mihomo: ${payload.detail}`;
    case "MIHOMO_EXITED_EARLY":
      return payload.excerpt?.trim()
        ? `mihomo завершился при запуске: ${payload.excerpt.trim()}`
        : "mihomo завершился при запуске";
    case "MIHOMO_VERSION_TOO_OLD":
      return `Скачанная версия mihomo (${payload.version}) ниже минимально требуемой 1.19.34. Обновление отменено.`;
    case "WATCHDOG_MIHOMO_EXITED":
      return payload.killSwitchFailed
        ? "Процесс mihomo завершился (ошибка активации Kill-Switch)"
        : "Процесс mihomo неожиданно завершился";
    case "WATCHDOG_INTERCEPTOR_STOPPED":
      if (!payload.killSwitchFailed) {
        return "Перехватчик ProxiFyre или драйвер ndisrd остановлен";
      }
      return payload.detail
        ? `Перехватчик ProxiFyre или драйвер ndisrd остановлен (ошибка активации Kill-Switch: ${payload.detail})`
        : "Перехватчик ProxiFyre или драйвер ndisrd остановлен (ошибка активации Kill-Switch)";
    case "SERVICE_NOT_INSTALLED":
      return "Служба lark-service не установлена. Установите её в «Настройках».";
    case "UAC_CANCELLED":
      return "Запрос прав администратора (UAC) отменён.";
    case "SERVICE_UNAUTHORIZED_CALLER":
      return "Системная служба привязана к другой папке Lark. Нажмите «Переустановить службу» в «Настройках».";
    case "SERVICE_PIPE_UNAVAILABLE":
      return "Системная служба Lark не запущена. Откройте «Настройки» и нажмите «Установить службу».";
    case "SERVICE_ACCESS_DENIED":
      return "Нет доступа к системной службе Lark. Переустановите службу в «Настройках».";
    case "PROFILE_NOT_FOUND":
      return `Профиль '${payload.profileId}' не найден`;
    case "INVALID_PROFILE_ID":
      return `Некорректный идентификатор профиля: '${payload.profileId}'`;
    case "INVALID_PORT":
      return `Порт ${payload.port} должен быть в диапазоне 1024..65535`;
    case "INVALID_PORT_RANGE":
      return "Порты локальных прокси должны быть в диапазоне 1024..65535";
    case "UDP_DIAGNOSTICS_REQUIRES_VPN":
      return "Для диагностики UDP необходимо активное VPN-подключение.";
    case "INVALID_NETWORK_RULE":
      return formatNetworkRuleInvalidReason(payload.reason, payload.value);
    case "APP_FOLDER_INVALID":
      return "Некорректная папка приложения для расширения правила";
    case "APP_RULE_ID_INVALID":
      return "Некорректный идентификатор правила приложения";
    case "APP_RULE_NOT_FOUND":
      return `Правило приложения '${payload.appId}' не найдено`;
    case "APP_PATH_EMPTY":
      return "Путь не может быть пустым";
    case "COMPONENT_ASSET_MISSING":
      return formatMissingAsset(payload.component);
    case "GITHUB_RATE_LIMIT":
      return "Превышен лимит запросов GitHub API (403). Повторите попытку через пару минут.";
    case "UPDATER_CHECKSUM_MISSING":
      return `В релизе ${formatComponentTitle(payload.component)} отсутствует контрольная сумма SHA-256. Обновление отменено.`;
    case "UPDATER_CHECKSUM_MISMATCH":
      return `Контрольная сумма SHA-256 ${formatComponentTitle(payload.component)} не совпала. Обновление отменено.`;
    case "INSTALLER_CANCELLED":
      return payload.uacRejected
        ? "Установка ProxiFyre отменена (запрос прав администратора UAC отклонён)."
        : "Установка ProxiFyre отменена пользователем.";
    case "INSTALLER_TIMED_OUT":
      return payload.stillRunning
        ? "Превышено время ожидания завершения установщика ProxiFyre (установщик ещё активен; перезапуск службы отменён)."
        : "Превышено время ожидания завершения установщика ProxiFyre (установка прервана по таймауту).";
    case "INSTALLER_EXIT_CODE":
      return `Установщик ProxiFyre завершился с кодом ${payload.exitCode}.`;
    case "MODULE_BLOCKED":
      return payload.detail.trim() || "Подключение заблокировано политикой модуля.";
    case "TECHNICAL": {
      const label = formatErrorCategory(payload.category);
      const detail = payload.detail.trim();
      return detail ? `${label}: ${detail}` : label;
    }
    default: {
      const _exhaustive: never = payload;
      return _exhaustive;
    }
  }
}

export function formatError(err: unknown): string {
  if (isAppErrorPayload(err)) {
    return formatErrorPayload(err);
  }
  if (typeof err === "string") {
    return err.trim() || "Неизвестная ошибка";
  }
  if (err instanceof Error) {
    return err.message.trim() || err.name.trim() || "Неизвестная ошибка";
  }
  if (err && typeof err === "object") {
    const maybe = err as {
      message?: unknown;
      code?: unknown;
      error?: unknown;
    };
    if (typeof maybe.message === "string" && maybe.message.trim()) {
      return maybe.message.trim();
    }
    if (typeof maybe.error === "string" && maybe.error.trim()) {
      return maybe.error.trim();
    }
    if (typeof maybe.code === "string" && maybe.code.trim()) {
      return maybe.code.trim();
    }
  }
  return "Неизвестная ошибка";
}
