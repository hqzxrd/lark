# Lark Windows Sandbox Full-OS Verification

Runs real Windows SCM (`LarkHelperService`), real single-instance enforcement, and real clean uninstall/reinstall checks inside a disposable Windows 11 Sandbox VM with **zero impact** on the host OS, `v2rayN`, or network settings.

## Prerequisites (One-time on Windows 11 Pro/Enterprise)

If Windows Sandbox is not enabled yet, run once in an Administrator PowerShell and reboot:

```powershell
Enable-WindowsOptionalFeature -Online -FeatureName "Containers-DisposableClientVM" -All
```

## Usage

```powershell
# Base portable release
powershell -NoProfile -ExecutionPolicy Bypass -File tests/sandbox/launch-sandbox.ps1 -Variant base

# Portable release with local modules
powershell -NoProfile -ExecutionPolicy Bypass -File tests/sandbox/launch-sandbox.ps1 -Variant local
```

Results are written to `tests/sandbox/results/sandbox-report.json`.
