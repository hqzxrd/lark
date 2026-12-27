//! `mihomo` binary discovery, version probing/parsing, free port selection, and secret generation.

use std::io::Read;
use std::net::{Ipv4Addr, TcpListener, UdpSocket};
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use rand::RngCore;
use tracing::warn;

use crate::infra::storage::PortableStorage;
use lark_core::diagnostics::AppErrorPayload;
use lark_core::error::{AppError, AppResult};
use lark_core::models::AppSettings;

#[cfg(windows)]
use super::CREATE_NO_WINDOW;
use super::MIN_MIHOMO_VERSION;

/// Pre-release channel prefixes parsed from `mihomo -v` output (e.g. `alpha-1a2b3c4`).
const MIHOMO_PRERELEASE_PREFIXES: &[&str] = &["alpha-", "beta-"];
const PROBE_POLL_INTERVAL: Duration = Duration::from_millis(20);
const EPHEMERAL_PORT_BASE: u16 = 20_000;
const EPHEMERAL_PORT_SPAN: u16 = 29_000;
const API_SECRET_BYTES: usize = 32;

/// Resolves the `mihomo.exe` binary path in strict priority order:
/// 1. Explicit `settings.mihomo_path` (relative paths resolved from portable `base_dir`)
/// 2. `<base_dir>/bin/mihomo.exe`
/// 3. `PATH` lookup (`mihomo.exe` / `mihomo`)
pub fn resolve_mihomo_binary(settings: &AppSettings, storage: &PortableStorage) -> AppResult<PathBuf> {
    let mut searched = Vec::new();

    if let Some(configured) = settings.mihomo_path.as_deref() {
        let trimmed = configured.trim();
        if !trimmed.is_empty() {
            let candidate = PathBuf::from(trimmed);
            let resolved = if candidate.is_absolute() {
                candidate
            } else {
                storage.base_dir().join(candidate)
            };
            if resolved.is_file() {
                return Ok(resolved);
            }
            warn!(
                path = %resolved.display(),
                "Configured mihomo_path does not exist; falling back to bundled/PATH lookup"
            );
            searched.push(resolved.display().to_string());
        }
    }

    let bundled_name = if cfg!(windows) { "mihomo.exe" } else { "mihomo" };
    let bundled = storage.bin_dir().join(bundled_name);
    if bundled.is_file() {
        return Ok(bundled);
    }
    searched.push(bundled.display().to_string());

    #[cfg(debug_assertions)]
    {
        if let Some(workspace_root) = storage
            .base_dir()
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.parent())
        {
            let dev_bundled = workspace_root.join("bin").join(bundled_name);
            if dev_bundled.is_file() {
                return Ok(dev_bundled);
            }
            searched.push(dev_bundled.display().to_string());
        }
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        let candidates: &[&str] = if cfg!(windows) {
            &["mihomo.exe", "mihomo"]
        } else {
            &["mihomo"]
        };
        for dir in std::env::split_paths(&path_var) {
            for name in candidates {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
        }
    }
    searched.push("PATH".to_string());

    warn!(
        searched = %searched.join(", "),
        "mihomo binary not found"
    );
    Err(AppError::Coded(AppErrorPayload::MihomoNotFound))
}

/// Parsed `mihomo -v` output and its compatibility against [`MIN_MIHOMO_VERSION`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MihomoVersion {
    pub version: String,
    /// `true` when the parsed semver is at least [`MIN_MIHOMO_VERSION`].
    pub meets_min_version: bool,
}

/// Runs `mihomo -v` with `CREATE_NO_WINDOW` and a 5-second timeout, extracting the version
/// and checking whether it meets [`MIN_MIHOMO_VERSION`].
pub fn probe_version(bin: &Path) -> AppResult<MihomoVersion> {
    const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

    let mut cmd = Command::new(bin);
    cmd.arg("-v")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd
        .spawn()
        .map_err(|err| AppError::Mihomo(format!("Failed to execute '{}' -v: {err}", bin.display())))?;

    let stdout_handle = child.stdout.take().map(|mut pipe| {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            buf
        })
    });
    let stderr_handle = child.stderr.take().map(|mut pipe| {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            buf
        })
    });

    let deadline = Instant::now() + PROBE_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(AppError::Mihomo(format!(
                        "Timed out probing version of '{}' after {}s",
                        bin.display(),
                        PROBE_TIMEOUT.as_secs()
                    )));
                }
                thread::sleep(PROBE_POLL_INTERVAL);
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(AppError::Mihomo(format!(
                    "Failed waiting for '{}' -v: {err}",
                    bin.display()
                )));
            }
        }
    };

    let stdout_bytes = stdout_handle.and_then(|h| h.join().ok()).unwrap_or_default();
    let stderr_bytes = stderr_handle.and_then(|h| h.join().ok()).unwrap_or_default();

    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
        return Err(AppError::Mihomo(format!(
            "mihomo -v exited with status {}: {}",
            status, stderr
        )));
    }

    let stdout = String::from_utf8_lossy(&stdout_bytes);
    let stderr = String::from_utf8_lossy(&stderr_bytes);
    let combined = if stdout.trim().is_empty() {
        stderr.as_ref()
    } else {
        stdout.as_ref()
    };

    Ok(parse_mihomo_version(combined))
}

/// Parses the output of `mihomo -v` and evaluates whether it meets `MIN_MIHOMO_VERSION` (`1.19.34`).
pub fn parse_mihomo_version(output: &str) -> MihomoVersion {
    let first_line = output.lines().find(|l| !l.trim().is_empty()).unwrap_or("").trim();

    for token in first_line.split_whitespace() {
        let trimmed = token.trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | '[' | ']'));
        let stripped = trimmed
            .strip_prefix('v')
            .or_else(|| trimmed.strip_prefix('V'))
            .unwrap_or(trimmed);

        if let Some((major, minor, patch)) = parse_semver_prefix(stripped) {
            return MihomoVersion {
                version: stripped.to_string(),
                meets_min_version: (major, minor, patch) >= MIN_MIHOMO_VERSION,
            };
        }
    }

    // Fallback for alpha / custom tags like `Mihomo Meta alpha-1a2b3c4 ...`
    for token in first_line.split_whitespace() {
        if MIHOMO_PRERELEASE_PREFIXES
            .iter()
            .any(|prefix| token.starts_with(prefix))
        {
            return MihomoVersion {
                version: token.to_string(),
                meets_min_version: false,
            };
        }
    }

    let fallback = if first_line.is_empty() {
        "unknown".to_string()
    } else {
        first_line.to_string()
    };
    MihomoVersion {
        version: fallback,
        meets_min_version: false,
    }
}

fn parse_semver_prefix(token: &str) -> Option<(u32, u32, u32)> {
    let core = token.split(['-', '+']).next().unwrap_or(token);
    let mut parts = core.split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = parts.next()?.parse().ok()?;
    let patch: u32 = match parts.next() {
        Some(p) => p.parse().ok()?,
        None => 0,
    };
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Picks an unused port on `127.0.0.1` verified free on both TCP and UDP.
///
/// On Windows 10/11 with Hyper-V / WSL2 / Docker / Windows Sandbox enabled, WinNAT reserves
/// contiguous 100-port blocks separately for TCP and UDP within the ephemeral range (49152–65535),
/// so sequential TCP-only `bind(0)` calls can walk into a 600-port UDP exclusion block and fail
/// with `WSAEACCES (10013)`. We probe OS-ephemeral TCP, then OS-ephemeral UDP, and finally
/// random ports in the non-ephemeral user range `20000..49000` (outside WinNAT exclusions).
pub fn pick_free_local_port() -> AppResult<u16> {
    let mut last_err: Option<(u16, String)> = None;

    // 1. Fast path: OS-ephemeral TCP port checked against UDP.
    {
        let mut rejected = Vec::new();
        for _ in 0..8 {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .map_err(|err| AppError::Mihomo(format!("Failed to bind ephemeral loopback port: {err}")))?;
            let port = listener
                .local_addr()
                .map_err(|err| AppError::Mihomo(format!("Failed to inspect ephemeral port: {err}")))?
                .port();

            match UdpSocket::bind((Ipv4Addr::LOCALHOST, port)) {
                Ok(udp) => {
                    drop(udp);
                    drop(listener);
                    return Ok(port);
                }
                Err(err) => {
                    last_err = Some((port, format!("UDP bind failed: {err}")));
                    rejected.push(listener);
                }
            }
        }
    }

    // 2. Fallback: OS-ephemeral UDP port (automatically skips Windows UDP exclusion ranges)
    //    checked against TCP.
    {
        let mut rejected = Vec::new();
        for _ in 0..8 {
            if let Ok(udp) = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)) {
                if let Ok(addr) = udp.local_addr() {
                    let port = addr.port();
                    match TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
                        Ok(tcp) => {
                            drop(tcp);
                            drop(udp);
                            return Ok(port);
                        }
                        Err(err) => {
                            last_err = Some((port, format!("TCP bind failed: {err}")));
                            rejected.push(udp);
                        }
                    }
                }
            }
        }
    }

    // 3. Fallback: random high user ports (20000..49000) outside Windows ephemeral exclusions.
    let mut rand_bytes = [0u8; 64];
    rand::rngs::OsRng.fill_bytes(&mut rand_bytes);
    for &chunk in rand_bytes.as_chunks::<2>().0 {
        let raw = u16::from_le_bytes(chunk);
        let port = EPHEMERAL_PORT_BASE + (raw % EPHEMERAL_PORT_SPAN);
        match (
            TcpListener::bind((Ipv4Addr::LOCALHOST, port)),
            UdpSocket::bind((Ipv4Addr::LOCALHOST, port)),
        ) {
            (Ok(tcp), Ok(udp)) => {
                drop(udp);
                drop(tcp);
                return Ok(port);
            }
            (Err(err), _) => last_err = Some((port, format!("TCP bind failed: {err}"))),
            (_, Err(err)) => last_err = Some((port, format!("UDP bind failed: {err}"))),
        }
    }

    let detail = last_err
        .map(|(p, e)| format!(" (last port {p}: {e})"))
        .unwrap_or_default();
    Err(AppError::Mihomo(format!(
        "Failed to allocate a loopback port free on both TCP and UDP{detail}"
    )))
}

/// Generates a cryptographically secure 32-byte random Bearer token encoded as 64 hex chars.
pub fn generate_random_secret() -> String {
    let mut bytes = [0u8; API_SECRET_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let mut hex = String::with_capacity(API_SECRET_BYTES * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}
