/**
 * Centralized Russian notification toasts, banner headings, and client-side validation messages.
 */

export const UI_MESSAGES = {
  runtimeErrorTitle: "Ошибка подключения",
  runtimeDegradedTitle: "Соединение ограничено",
  systemProxyDisabled: "Системный прокси Windows отключён",
  udpOffloadDisabled: "Windows UDP Offload (URO/USO) отключён",
  appAdded: "Приложение добавлено",
  appFolderExpanded: (displayName: string) => `Охвачена папка приложения: ${displayName}`,
  appFullFolderExpanded: (displayName: string) => `Охвачена вся папка: ${displayName}`,
  appNarrowedToExe: (displayName: string) => `Сужено до одного .exe: ${displayName}`,
  profileDeleted: (name: string) => `Удалён: ${name}`,
  profilesImported: (count: number) => `Импортировано профилей: ${count}`,
  profileYamlSaved: "YAML сохранён",
  componentVersionsRefreshed: "Список актуальных версий обновлён",
  logsCopied: "Логи скопированы",
  logsCopyFailed: "Не удалось скопировать",
} as const;

export const RULE_VALIDATION_MESSAGES = {
  emptyValue: "Введите значение правила",
  whitespaceOrComma: "Значение не должно содержать пробелы или запятые",
  invalidDomain: "Некорректное доменное имя",
  exactDomainWildcard: "Точный домен не должен содержать подстановки (*, +) или ведущую точку",
  invalidIpv4Cidr: "Некорректный IPv4 CIDR (пример: 10.0.0.0/8)",
  invalidIpv4Address: "Некорректный IPv4-адрес (пример: 10.0.0.0/8)",
  invalidIpv4Prefix: (maxPrefix: number) => `Маска IPv4 должна быть от /0 до /${maxPrefix}`,
  invalidIpv6Cidr: "Некорректный IPv6 CIDR (пример: fd00::/8)",
  invalidIpv6Prefix: (maxPrefix: number) => `Маска IPv6 должна быть от /0 до /${maxPrefix}`,
} as const;
