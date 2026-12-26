import type { HealthSeverity, PortOwner, Warning } from "@/shared/api/generated";

export interface FormattedWarning {
  code: string;
  severity: HealthSeverity;
  title: string;
  detail: string;
}

function formatPortOwner(owner: PortOwner | null, fallback: string): string {
  if (!owner) return fallback;
  return `процессом ${owner.processName} (PID ${owner.pid})`;
}

export function getWarningSeverity(warning: Warning): HealthSeverity {
  switch (warning.code) {
    case "PORTABLE_NOT_WRITABLE":
    case "PROXIFYRE_NOT_INSTALLED":
    case "NDISRD_NOT_RUNNING":
    case "KILL_SWITCH_ENGAGE_FAILED":
    case "PROTECTED_DNS_UPSTREAM_DOWN":
      return "error";
    case "MODULE":
      return warning.severity;
    case "GEODB_MISSING":
    case "MIHOMO_OLD_VERSION":
    case "WINDOWS_SYSTEM_PROXY_ACTIVE":
    case "WINDOWS_UDP_OFFLOAD_ENABLED":
    case "KS_DNS_UNPROTECTED":
    case "FIREWALL_PROFILE_DISABLED":
    case "PROXIFYRE_OLD_VERSION":
    case "PROXIFYRE_AUTO_START":
    case "SERVICE_NOT_INSTALLED":
    case "SERVICE_STOPPED":
    case "SERVICE_CALLER_MISMATCH":
    case "PHYSICAL_ADAPTER_NOT_FOUND":
    case "INTERCEPTOR_DEGRADED":
    case "PROTECTED_DNS_SERVICE_UNAVAILABLE":
    case "PROTECTED_DNS_PORT_BUSY":
    case "PROTECTED_DNS_START_FAILED":
    case "PROTECTED_DNS_NRPT_FAILED":
    case "CONFIG_PARSE_ERROR":
    case "KS_TARGET_UNRESOLVED":
    case "KS_TARGET_TRUNCATED":
    case "APP_TARGET_UNRESOLVED":
      return "warn";
    default: {
      const _exhaustive: never = warning;
      return _exhaustive;
    }
  }
}

export function formatWarning(warning: Warning): FormattedWarning {
  const severity = getWarningSeverity(warning);
  switch (warning.code) {
    case "PORTABLE_NOT_WRITABLE":
      return {
        code: warning.code,
        severity,
        title: "Папка конфигурации недоступна для записи",
        detail: warning.detail ?? "Переместите папку Lark из защищённой директории (например, в C:\\Tools\\Lark).",
      };
    case "GEODB_MISSING":
      return {
        code: warning.code,
        severity,
        title: "Отсутствуют Geo-базы маршрутизации (GeoSite / GeoIP)",
        detail:
          "Файлы geosite.dat / geoip.metadb не найдены: обход RU работает только для доменов .ru/.рф/.su. Загрузите Geo-базы в Настройках.",
      };
    case "MIHOMO_OLD_VERSION":
      return {
        code: warning.code,
        severity,
        title: "Устаревшая версия ядра mihomo",
        detail: `Обнаружена версия ${warning.version}, для полной совместимости с AmneziaWG 3.1 и Reality PQ рекомендуется >= 1.19.34.`,
      };
    case "WINDOWS_SYSTEM_PROXY_ACTIVE":
      return {
        code: warning.code,
        severity,
        title: `Включён системный прокси Windows (${warning.proxyServer})`,
        detail:
          "Глобальный системный прокси (например, от v2rayN) перехватывает браузеры и Electron-приложения в обход per-app режима Lark. Для приложений с Kill-Switch порт 10808 намеренно блокируется WFP — отключите системный прокси или используйте строгий порт 10809.",
      };
    case "WINDOWS_UDP_OFFLOAD_ENABLED":
      return {
        code: warning.code,
        severity,
        title: "Включён Windows UDP Offload (URO/USO)",
        detail:
          "Аппаратный UDP Offload на Windows 11 конфликтует с WinpkFilter (ProxiFyre) и вызывает просадки скорости и таймауты WireGuard/AWG.",
      };
    case "KS_DNS_UNPROTECTED":
      return {
        code: warning.code,
        severity,
        title: "Kill-Switch активен без Защищённого DNS",
        detail:
          "Системные DNS-запросы Windows (Dnscache / svchost.exe) идут в обход ProxiFyre. Включите «Защищённый DNS» в Настройках для полной защиты DNS-запросов приложений с Kill-Switch.",
      };
    case "FIREWALL_PROFILE_DISABLED":
      return {
        code: warning.code,
        severity,
        title: "Брандмауэр Windows отключён на активном сетевом профиле",
        detail:
          "Постоянный Kill-Switch (при закрытом Lark) использует правила Windows Defender Firewall и не сработает на отключённом профиле. Включите Брандмауэр Windows или держите Lark запущенным (динамический WFP-блок работает независимо).",
      };
    case "PROXIFYRE_NOT_INSTALLED":
      return {
        code: warning.code,
        severity,
        title: "Служба ProxiFyre не установлена",
        detail: "Установите ProxiFyre 2.9.0+ и драйвер WinpkFilter (ndisrd), чтобы работал per-app туннель.",
      };
    case "NDISRD_NOT_RUNNING":
      return {
        code: warning.code,
        severity,
        title: "Драйвер WinpkFilter (ndisrd) не запущен",
        detail: "Для перехвата трафика отдельных приложений требуется запущенный драйвер ndisrd.",
      };
    case "PROXIFYRE_OLD_VERSION":
      return {
        code: warning.code,
        severity,
        title: `Обнаружен ProxiFyre ${warning.version} (рекомендуется 2.9.0+)`,
        detail: `Установленная версия ProxiFyre ${warning.version} не поддерживает рекурсивные шаблоны папок \`**\`. Lark использует совместимый перебор \`.exe\`-файлов; обновите ProxiFyre до 2.9.0+, чтобы обновляемые приложения подхватывались автоматически.`,
      };
    case "PROXIFYRE_AUTO_START":
      return {
        code: warning.code,
        severity,
        title: "У ProxiFyreService включён автозапуск (Automatic)",
        detail:
          "Автозапуск ProxiFyre может блокировать интернет после перезагрузки, пока Lark не запущен. Переустановите службу в «Настройках» или переподключите VPN, чтобы перевести его в Manual.",
      };
    case "SERVICE_NOT_INSTALLED":
      return {
        code: warning.code,
        severity,
        title: "Служба перехвата не установлена",
        detail:
          "Установите службу lark-service в Настройках для per-app туннелирования и Kill-Switch без UAC-запросов.",
      };
    case "SERVICE_STOPPED":
      return {
        code: warning.code,
        severity,
        title: "Служба перехвата остановлена",
        detail: "Служба lark-service установлена, но остановлена. Нажмите «Переустановить» в Настройках.",
      };
    case "SERVICE_CALLER_MISMATCH":
      return {
        code: warning.code,
        severity,
        title: "Служба привязана к другому экземпляру Lark",
        detail:
          "Служба lark-service запущена, но ожидает другой путь lark.exe. Нажмите «Переустановить» в Настройках, чтобы привязать текущий бинарник.",
      };
    case "PHYSICAL_ADAPTER_NOT_FOUND":
      return {
        code: warning.code,
        severity,
        title: "Физический сетевой адаптер не обнаружен",
        detail:
          "Привязка mihomo к физическому интерфейсу включена, но подходящий физический адаптер с рабочим IPv4 не найден — используется стандартная таблица маршрутизации Windows.",
      };
    case "KILL_SWITCH_ENGAGE_FAILED":
      return {
        code: warning.code,
        severity,
        title: "Kill-Switch не удалось активировать (возможна утечка трафика)",
        detail: `Не удалось применить блокировку WFP/Firewall для приложений с Kill-Switch (${warning.detail}). Проверьте службу lark-service в Настройках.`,
      };
    case "INTERCEPTOR_DEGRADED":
      return {
        code: warning.code,
        severity,
        title: "Per-app перехват не активен",
        detail:
          "Служба ProxiFyre или драйвер WinpkFilter (ndisrd) не активны — перехват приложений временно не работает.",
      };
    case "PROTECTED_DNS_SERVICE_UNAVAILABLE":
      return {
        code: warning.code,
        severity,
        title: "Защищённый DNS не активен (требуется lark-service)",
        detail:
          "Для переключения системного DNS через Windows NRPT установите и запустите службу lark-service на вкладке «Настройки → Компоненты». VPN подключён с обычным системным DNS.",
      };
    case "PROTECTED_DNS_PORT_BUSY": {
      const ownerInfo = formatPortOwner(warning.owner, "другой службой или программой");
      return {
        code: warning.code,
        severity,
        title: `Защищённый DNS не активен (порт ${warning.protocol} 127.0.0.1:53 занят)`,
        detail: `Локальный DNS-порт 127.0.0.1:53 уже занят ${ownerInfo}. Закройте сторонний DNS-фильтр (например, AdGuard / YogaDNS / ICS) или отключите «Защищённый DNS». VPN подключён с обычным системным DNS.`,
      };
    }
    case "PROTECTED_DNS_START_FAILED":
      return {
        code: warning.code,
        severity,
        title: "Защищённый DNS не активен (ошибка запуска DNS-сервера)",
        detail: `Ядро mihomo не смогло открыть 127.0.0.1:53 (${warning.detail}). Системный DNS оставлен без изменений.`,
      };
    case "PROTECTED_DNS_NRPT_FAILED":
      return {
        code: warning.code,
        severity,
        title: "Не удалось применить NRPT для Защищённого DNS",
        detail: warning.detail,
      };
    case "PROTECTED_DNS_UPSTREAM_DOWN":
      return {
        code: warning.code,
        severity,
        title: "Защищённый DNS: активный VPN-сервер не отвечает",
        detail:
          "Защищённый DNS (127.0.0.1:53) перенаправляет системные запросы через активный прокси, но сервер перестал отвечать. Переключите сервер или отключите VPN для восстановления DNS.",
      };
    case "CONFIG_PARSE_ERROR":
      return {
        code: warning.code,
        severity,
        title: "Повреждён файл конфигурации (создана резервная копия .corrupt.bak)",
        detail: warning.backupName
          ? `${warning.fileName} повреждён (${warning.detail}) — копия сохранена в ${warning.backupName}`
          : `${warning.fileName} повреждён (${warning.detail})`,
      };
    case "KS_TARGET_UNRESOLVED":
      return {
        code: warning.code,
        severity,
        title: "Kill-Switch: не найдены исполняемые файлы для части правил",
        detail: `Следующие правила с Kill-Switch не удалось сопоставить ни с одним .exe (остальные правила работают): ${warning.appName} (${warning.target}). Проверьте путь к приложению.`,
      };
    case "KS_TARGET_TRUNCATED": {
      const found = warning.total !== null ? ` (найдено ${warning.total})` : "";
      return {
        code: warning.code,
        severity,
        title: "Kill-Switch: папка правила превысила лимит сканирования .exe",
        detail: `Правило ${warning.appName} содержит слишком много подпапок или .exe-файлов (лимит ${warning.limit}${found}) — часть дочерних бинарников может быть не покрыта WFP. Сузьте путь до конкретной папки приложения.`,
      };
    }
    case "APP_TARGET_UNRESOLVED":
      return {
        code: warning.code,
        severity,
        title: `Не найдены исполняемые файлы для ${warning.appName}`,
        detail: `Цель «${warning.target}» для «${warning.appName}» не совпала ни с одним установленным исполняемым файлом или папкой и была пропущена.`,
      };
    case "MODULE":
      return {
        code: warning.moduleCode,
        severity: warning.severity,
        title: warning.title,
        detail: warning.detail,
      };
    default: {
      const _exhaustive: never = warning;
      return _exhaustive;
    }
  }
}
