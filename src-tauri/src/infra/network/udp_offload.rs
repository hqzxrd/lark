//! Detects and disables Windows global UDP Receive/Send Offload (URO/USO) via `netsh`.
//!
//! Keeps both English and Russian `netsh` parsing tokens so detection works on localized Windows.

use lark_core::error::AppResult;

#[cfg(all(windows, test))]
pub(crate) use crate::infra::win32::process_exec::system32_dir;

/// Returns `true` when Windows global UDP Receive Offload (URO) or UDP Send Offload (USO) is enabled.
/// On Windows 11 24H2+/26H2, URO/USO interferes with WinpkFilter (`ndisrd.sys`) user-mode interception
/// and can stall WireGuard/AmneziaWG UDP streams.
pub fn is_windows_udp_offload_enabled() -> bool {
    #[cfg(windows)]
    {
        win_offload::is_windows_udp_offload_enabled()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Fallback elevated invocation of `netsh int udp set global uro=disabled uso=disabled`
/// when `lark-service` is not yet updated or installed.
pub fn disable_windows_udp_offload_elevated() -> AppResult<()> {
    #[cfg(windows)]
    {
        win_offload::disable_windows_udp_offload_elevated()
    }
    #[cfg(not(windows))]
    {
        Ok(())
    }
}

#[cfg(windows)]
mod win_offload {
    use std::io::Read;
    use std::os::windows::process::CommandExt;
    use std::process::Stdio;
    use std::sync::{Condvar, Mutex, OnceLock};
    use std::time::Duration;

    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

    use crate::infra::win32::process_exec::{
        run_elevated_shell_execute, system32_dir, wait_child_with_timeout, ElevatedExecOutcome, ElevatedExecSpec,
    };
    use crate::infra::win32::strings::strip_extended_prefix;
    use crate::sync::MutexExt;
    use lark_core::error::{AppError, AppResult};

    /// Localized substrings emitted by `netsh int udp show global` for UDP Receive/Send Offload.
    const NETSH_URO_MARKERS: &[&str] = &["receive offload", "разгрузк"];
    const NETSH_USO_MARKERS: &[&str] = &["send offload", "разгрузк"];
    const NETSH_ENABLED_MARKERS: &[&str] = &["enabled", "включено", "вкл."];
    const NETSH_ELEVATED_TIMEOUT_MS: u32 = 15_000;

    #[link(name = "kernel32")]
    extern "system" {
        fn MultiByteToWideChar(
            code_page: u32,
            flags: u32,
            multi_byte_str: *const u8,
            multi_byte_len: i32,
            wide_char_str: *mut u16,
            wide_char_len: i32,
        ) -> i32;
    }

    #[derive(Default)]
    struct UdpOffloadFlight {
        in_flight: bool,
        generation: u64,
        last_result: bool,
    }

    struct FlightResetGuard<'a> {
        lock: &'a Mutex<UdpOffloadFlight>,
        cvar: &'a Condvar,
        result: bool,
    }

    impl Drop for FlightResetGuard<'_> {
        fn drop(&mut self) {
            let mut st = self.lock.lock_unpoisoned();
            st.last_result = self.result;
            st.generation = st.generation.wrapping_add(1);
            st.in_flight = false;
            self.cvar.notify_all();
        }
    }

    pub fn is_windows_udp_offload_enabled() -> bool {
        let (lock, cvar) = udp_offload_flight();
        {
            let mut st = lock.lock_unpoisoned();
            if st.in_flight {
                let observed_gen = st.generation;
                while st.in_flight && st.generation == observed_gen {
                    st = cvar.wait(st).unwrap_or_else(|p| p.into_inner());
                }
                return st.last_result;
            }
            st.in_flight = true;
        }

        let mut guard = FlightResetGuard {
            lock,
            cvar,
            result: false,
        };
        guard.result = probe_windows_udp_offload_once();
        guard.result
    }

    pub fn disable_windows_udp_offload_elevated() -> AppResult<()> {
        let sys32 = system32_dir()?;
        let cmd_path = sys32.join("cmd.exe");
        let netsh_path = sys32.join("netsh.exe");
        let netsh_raw = netsh_path
            .to_str()
            .ok_or_else(|| AppError::Network("Invalid netsh.exe path".to_string()))?;
        let netsh_clean = strip_extended_prefix(netsh_raw);
        if netsh_clean.contains('"') {
            return Err(AppError::Network(
                "netsh.exe path contains forbidden characters".to_string(),
            ));
        }

        let params = format!(
            "/d /s /c \"\"{netsh_clean}\" int udp set global uro=disabled & \"{netsh_clean}\" int udp set global uso=disabled\""
        );
        let outcome = run_elevated_shell_execute(ElevatedExecSpec {
            file: &cmd_path,
            params: Some(&params),
            directory: Some(&sys32),
            show_cmd: SW_HIDE.0,
            timeout_ms: NETSH_ELEVATED_TIMEOUT_MS,
            terminate_on_timeout: true,
        })
        .map_err(|e| AppError::Network(format!("Failed to launch elevated netsh: {e}")))?;

        match outcome {
            ElevatedExecOutcome::Exited(0) => Ok(()),
            ElevatedExecOutcome::Exited(code) => Err(AppError::Network(format!("netsh exited with code {code}"))),
            ElevatedExecOutcome::Cancelled => Err(AppError::Network(
                "Disabling UDP Offload was cancelled (UAC elevation rejected)".to_string(),
            )),
            ElevatedExecOutcome::TimedOut { .. } => Err(AppError::Network(
                "Timed out waiting to disable UDP Offload (URO/USO)".to_string(),
            )),
        }
    }

    fn udp_offload_flight() -> &'static (Mutex<UdpOffloadFlight>, Condvar) {
        static FLIGHT: OnceLock<(Mutex<UdpOffloadFlight>, Condvar)> = OnceLock::new();
        FLIGHT.get_or_init(|| (Mutex::new(UdpOffloadFlight::default()), Condvar::new()))
    }

    fn probe_windows_udp_offload_once() -> bool {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const NETSH_TIMEOUT: Duration = Duration::from_secs(3);

        let Ok(sys32) = system32_dir() else {
            return false;
        };
        let netsh_path = sys32.join("netsh.exe");
        let Ok(mut child) = std::process::Command::new(&netsh_path)
            .current_dir(&sys32)
            .args(["int", "udp", "show", "global"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
        else {
            return false;
        };

        let stdout_handle = child.stdout.take().map(|pipe| {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = pipe.take(64 * 1024).read_to_end(&mut buf);
                buf
            })
        });

        let Some(status) = wait_child_with_timeout(&mut child, NETSH_TIMEOUT) else {
            return false;
        };
        let stdout_bytes = stdout_handle.and_then(|h| h.join().ok()).unwrap_or_default();
        if !status.success() {
            return false;
        }

        // Decode console OEM codepage (handles Russian CP866, English, German, etc.).
        let text = decode_oem_console_bytes(&stdout_bytes).to_lowercase();
        text.lines().any(|line| {
            let trimmed = line.trim();
            let is_offload_key = NETSH_URO_MARKERS.iter().any(|m| trimmed.contains(m))
                || NETSH_USO_MARKERS.iter().any(|m| trimmed.contains(m));
            let is_enabled_val = NETSH_ENABLED_MARKERS.iter().any(|m| trimmed.contains(m));
            is_offload_key && is_enabled_val
        })
    }

    fn decode_oem_console_bytes(bytes: &[u8]) -> String {
        const CP_OEMCP: u32 = 1;
        if bytes.is_empty() {
            return String::new();
        }
        let Ok(in_len) = i32::try_from(bytes.len()) else {
            return String::from_utf8_lossy(bytes).into_owned();
        };
        // SAFETY: `bytes.as_ptr()` is valid for `in_len` bytes; NULL output probes required WCHAR length.
        let wide_len = unsafe { MultiByteToWideChar(CP_OEMCP, 0, bytes.as_ptr(), in_len, std::ptr::null_mut(), 0) };
        if wide_len <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        let mut wide = vec![0u16; wide_len as usize];
        // SAFETY: `wide` is allocated to the exact `wide_len` returned by the probe call above.
        let written = unsafe { MultiByteToWideChar(CP_OEMCP, 0, bytes.as_ptr(), in_len, wide.as_mut_ptr(), wide_len) };
        if written <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        String::from_utf16_lossy(&wide[..(written as usize).min(wide.len())])
    }
}
