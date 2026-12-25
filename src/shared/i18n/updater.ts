import type {
  ComponentProgressEvent,
  ComponentUpdateResult,
  GeoDbInstallStateDto,
  ManagedComponentId,
} from "@/shared/api/generated";

const BYTES_PER_MIB = 1024 * 1024;

export function formatComponentTitle(component: ManagedComponentId): string {
  switch (component) {
    case "mihomo":
      return "mihomo";
    case "proxifyre":
      return "ProxiFyre";
    case "geodb":
      return "Geo-базы";
    default: {
      const _exhaustive: never = component;
      return _exhaustive;
    }
  }
}

export function formatGeodbInstalledLabel(state: GeoDbInstallStateDto | null | undefined): string | null {
  if (!state) return null;
  switch (state.kind) {
    case "missing":
      return null;
    case "partial":
      return "Частично";
    case "installed": {
      const mb = state.totalBytes / BYTES_PER_MIB;
      return `Установлены (${mb.toFixed(1)} МБ)`;
    }
    default: {
      const _exhaustive: never = state;
      return _exhaustive;
    }
  }
}

export function formatComponentProgressMessage(event: ComponentProgressEvent): string {
  const { component, stage } = event;
  switch (stage) {
    case "checking":
      switch (component) {
        case "mihomo":
          return "Поиск последнего релиза mihomo…";
        case "proxifyre":
          return "Поиск последнего релиза ProxiFyre…";
        case "geodb":
          return "Поиск актуальных Geo-баз…";
      }
      break;
    case "downloading":
      switch (component) {
        case "mihomo":
          return "Скачивание архива mihomo…";
        case "proxifyre":
          return "Скачивание установщика ProxiFyre…";
        case "geodb":
          return "Скачивание Geo-баз…";
      }
      break;
    case "verifying":
      switch (component) {
        case "mihomo":
          return "Распаковка и проверка mihomo.exe…";
        case "proxifyre":
          return "Проверка контрольной суммы SHA-256…";
        case "geodb":
          return "Проверка Geo-баз…";
      }
      break;
    case "installing":
      switch (component) {
        case "mihomo":
          return "Установка mihomo…";
        case "proxifyre":
          return "Установка ProxiFyre (подтвердите UAC)…";
        case "geodb":
          return "Установка geoip.metadb и geosite.dat…";
      }
      break;
    case "reconnecting":
      switch (component) {
        case "mihomo":
          return "Переподключение VPN с новым ядром…";
        case "proxifyre":
          return "Перезапуск перехватчика ProxiFyre…";
        case "geodb":
          return "Применение обновлённых Geo-баз…";
      }
      break;
    case "done":
      switch (component) {
        case "mihomo":
          return "Ядро mihomo обновлено";
        case "proxifyre":
          return "ProxiFyre обновлён";
        case "geodb":
          return "Geo-базы обновлены";
      }
      break;
    default: {
      const _exhaustive: never = stage;
      return _exhaustive;
    }
  }
  const _exhaustiveComponent: never = component;
  return _exhaustiveComponent;
}

export function formatComponentUpdateResultMessage(result: ComponentUpdateResult): string {
  switch (result.component) {
    case "mihomo":
      return result.reconnected
        ? `Ядро mihomo обновлено до версии ${result.version} (VPN переподключён)`
        : `Ядро mihomo обновлено до версии ${result.version}`;
    case "proxifyre":
      return result.reconnected
        ? `ProxiFyre обновлён до версии v${result.version} (перехватчик перезапущен)`
        : `ProxiFyre обновлён до версии v${result.version}`;
    case "geodb":
      return result.reconnected
        ? `Geo-базы (geoip.metadb, geosite.dat) обновлены (${result.version}) и применены`
        : `Geo-базы (geoip.metadb, geosite.dat) обновлены (${result.version})`;
    default: {
      const _exhaustive: never = result.component;
      return _exhaustive;
    }
  }
}
