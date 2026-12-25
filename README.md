# Lark

Лёгкий портативный VPN/прокси-клиент для Windows (Tauri v2: Rust + React/TypeScript) поверх ядра **`mihomo`**.

## Основные возможности

- **Туннелирование по приложениям (TCP + UDP):** направляйте через VPN только отмеченные приложения с помощью `ProxiFyre` (*Windows Packet Filter*) — без глобального системного прокси Windows и без системного TUN-адаптера.
- **Per-App Kill-Switch:** блокировка прямого исходящего трафика выбранных приложений (включая MSIX/UWP и обновляемые пути) через Windows Filtering Platform (`lark-service.exe`), когда VPN выключен или оборван.
- **Гибкие правила маршрутизации:** правила по доменам/суффиксам и IP/CIDR (`Direct` / `Proxy` / `Block`), плюс независимый тумблер `RU → Direct`.
- **Совместимость со сторонними и корпоративными VPN:** привязка исходящего туннеля `mihomo` и прямого публичного трафика (`DIRECT-PHYS`) напрямую к физическому адаптеру с автоперепривязкой при смене сети (`Wi-Fi` ↔ `Ethernet`), а также опциональный **Защищённый DNS (DoH)** (`127.0.0.1:53` + Windows NRPT).
- **Универсальность по протоколам:** импорт и редактирование профилей `mihomo` (`vless://`, `hysteria2://`, `trojan://`, `tuic://`, `ss://`, WireGuard / AmneziaWG `.conf`, `vpn://`, сырой YAML, подписки).
- **Портативное хранение:** пользовательские профили, списки приложений, правила и временные файлы хранятся рядом с `lark.exe` (`./config/`, `./runtime/`, `./bin/`). Никакие личные конфиги и ключи не хранятся в репозитории.
- **Встроенный менеджер компонентов:** загрузка и обновление `mihomo`, `ProxiFyre` и баз GeoIP/GeoSite из официальных релизов GitHub прямо в разделе **Настройки**.
- **Портативные бинарники без внешних зависимостей:** release-сборка статически линкует MSVC CRT (нулевая зависимость от `VCRUNTIME140.dll` на чистой Windows 10/11).

## Требования для сборки (Windows 10/11 x64)

- [Rust](https://rustup.rs) (тулчейн MSVC `x86_64-pc-windows-msvc` + Visual Studio C++ Build Tools)
- [Bun](https://bun.sh)
- WebView2 Runtime (предустановлен в Windows 11)

## Сборка одной командой

```powershell
bun run dist
```

*(Либо напрямую через PowerShell: `powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build-portable.ps1`.)*

Эта команда автоматически:
1. Установит зависимости фронтенда (`bun install --frozen-lockfile`), если папки `node_modules/` ещё нет.
2. Проверит типы TypeScript и соберёт фронтенд (`dist/`).
3. Соберёт `lark.exe` и `lark-service.exe` в release-режиме (`src-tauri/target/release/`).
4. Проверит портативность бинарников (отсутствие зависимостей от VC++ DLL и `test-hooks`) и подготовит чистую портативную сборку в `release/lark/`.

## Первый запуск

1. Скачайте готовый архив `lark-v*-windows-x64-portable.zip` со страницы **Releases** (или соберите локально через `bun run dist`).
2. Распакуйте и запустите `lark.exe` из любой папки с правами на запись (не из `C:\Program Files` и не из `C:\Windows`).
3. Откройте **Настройки → Обновления**, чтобы скачать `mihomo.exe`, базы GeoDB (`geoip.metadb`, `geosite.dat`) и `ProxiFyre` (или положите `mihomo.exe` вручную в `./bin/`).
4. Установите вспомогательную службу `lark-service.exe` в **Настройках** (однократный запрос UAC) — она нужна для per-app перехвата и Kill-Switch.
5. Импортируйте профиль сервера на вкладке **Серверы** и выберите нужные программы на вкладке **Приложения**.

## Разработка и тесты

```powershell
# Запуск окна Tauri в dev-режиме
bun run tauri:dev

# Проверка типов фронтенда
bun run typecheck

# Unit- и IPC-тесты Rust
cargo test --manifest-path src-tauri/Cargo.toml --workspace -- --test-threads=1

# Сборка NSIS-установщика (опционально)
bun run tauri:build

# Полная проверка: сборка + тесты Rust + WebView2 E2E (требует bin/mihomo.exe)
bun run verify
```

## Подключаемые локальные модули

В Lark предусмотрены точки расширения в `.gitignore` (`src/modules/local/` и `src-tauri/src/modules/local/`) за Cargo-флагом `local-modules` и переменной `LARK_LOCAL_MODULES=1`, чтобы можно было локально подключать собственные модули без изменения файлов репозитория.

- Точка входа фронтенда: `src/modules/local/registry.ts` (экспортирует `optionalModules: OptionalModule[]`).
- Точка входа Rust: `src-tauri/src/modules/local/mod.rs` (`LocalModulesHandle` с методами `register`, `attach_plugins`, `on_setup`) и `src-tauri/src/modules/local/build_hook.rs` (`configure(attrs)`).
- Сборка с локальными модулями: `bun run dist:local` (результат в `release/lark-local/`).
