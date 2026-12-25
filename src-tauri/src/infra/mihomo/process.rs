use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use rand::RngCore;
use tracing::{debug, warn};

use crate::core::error::{AppError, AppResult};
use crate::core::models::AppSettings;
use crate::infra::storage::PortableStorage;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

/// Win32 `CREATE_NO_WINDOW` process creation flag.
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Minimum required mihomo version for modern protocol features (e.g. AWG 3.1, Reality PQ).
pub const MIN_MIHOMO_VERSION: (u32, u32, u32) = (1, 19, 34);

/// Maximum number of log lines retained in the in-memory ring buffer.
pub const MAX_LOG_RING_LINES: usize = 500;

/// Maximum bytes read per single log chunk/line to prevent unbounded RAM growth on newline-free output.
const MAX_LOG_LINE_BYTES: usize = 16 * 1024;

/// Maximum size in bytes of `runtime/mihomo.log` before rotating to `mihomo.log.1`.
const MAX_LOG_FILE_BYTES: u64 = 10 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct MihomoRuntimeInfo {
    pub binary_path: PathBuf,
    pub version: String,
    pub meets_min_version: bool,
    pub api_port: u16,
    pub api_secret: String,
    pub config_path: PathBuf,
    pub log_path: PathBuf,
    pub pid: u32,
}

/// Resolves the `mihomo.exe` binary path in strict priority order:
/// 1. Explicit `settings.mihomo_path` (relative paths resolved from portable `base_dir`)
/// 2. `<base_dir>/bin/mihomo.exe`
/// 3. `PATH` lookup (`mihomo.exe` / `mihomo`)
pub fn resolve_mihomo_binary(
    settings: &AppSettings,
    storage: &PortableStorage,
) -> AppResult<PathBuf> {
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

    let bundled_name = if cfg!(windows) {
        "mihomo.exe"
    } else {
        "mihomo"
    };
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

    Err(AppError::NotFound(format!(
        "mihomo binary not found (searched: {})",
        searched.join(", ")
    )))
}

/// Runs `mihomo -v` with `CREATE_NO_WINDOW` and a 5-second timeout, extracts the version string,
/// and returns `(version, meets_min_1_19_34)`.
pub fn probe_version(bin: &Path) -> AppResult<(String, bool)> {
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

    let mut child = cmd.spawn().map_err(|err| {
        AppError::Mihomo(format!(
            "Failed to execute '{}' -v: {err}",
            bin.display()
        ))
    })?;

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
                thread::sleep(Duration::from_millis(20));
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

    let stdout_bytes = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr_bytes = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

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
pub fn parse_mihomo_version(output: &str) -> (String, bool) {
    let first_line = output.lines().find(|l| !l.trim().is_empty()).unwrap_or("").trim();

    for token in first_line.split_whitespace() {
        let trimmed = token.trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | '[' | ']'));
        let stripped = trimmed
            .strip_prefix('v')
            .or_else(|| trimmed.strip_prefix('V'))
            .unwrap_or(trimmed);

        if let Some((major, minor, patch)) = parse_semver_prefix(stripped) {
            let meets_min = (major, minor, patch) >= MIN_MIHOMO_VERSION;
            return (stripped.to_string(), meets_min);
        }
    }

    // Fallback for alpha / custom tags like `Mihomo Meta alpha-1a2b3c4 ...`
    for token in first_line.split_whitespace() {
        if token.starts_with("alpha-") || token.starts_with("beta-") {
            return (token.to_string(), false);
        }
    }

    let fallback = if first_line.is_empty() {
        "unknown".to_string()
    } else {
        first_line.to_string()
    };
    (fallback, false)
}

fn parse_semver_prefix(token: &str) -> Option<(u32, u32, u32)> {
    let core = token
        .split(['-', '+'])
        .next()
        .unwrap_or(token);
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
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|err| {
                AppError::Mihomo(format!("Failed to bind ephemeral loopback port: {err}"))
            })?;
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
    for chunk in rand_bytes.chunks_exact(2) {
        let raw = u16::from_le_bytes([chunk[0], chunk[1]]);
        let port = 20_000 + (raw % 29_000);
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
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let mut hex = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

#[cfg(windows)]
mod job_object {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;

    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };

    use crate::core::error::{AppError, AppResult};

    /// RAII Win32 Job Object handle configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
    /// When closed (including on process crash or termination), the Windows kernel
    /// immediately terminates all assigned child processes.
    pub(super) struct JobObjectHandle(HANDLE);

    // SAFETY: Win32 kernel `HANDLE`s are process-wide kernel object references and are safe to
    // transfer across threads and close from any thread.
    unsafe impl Send for JobObjectHandle {}
    // SAFETY: We only pass the handle to thread-safe Win32 Job Object APIs (`AssignProcessToJobObject`,
    // `TerminateJobObject`, `CloseHandle`).
    unsafe impl Sync for JobObjectHandle {}

    impl JobObjectHandle {
        pub(super) fn create_kill_on_close() -> AppResult<Self> {
            // SAFETY: Creating an anonymous Job Object with default security attributes.
            let handle = unsafe { CreateJobObjectW(None, PCWSTR::null()) }.map_err(|err| {
                AppError::Mihomo(format!("Failed to create Win32 Job Object: {err}"))
            })?;

            let guard = Self(handle);

            let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

            // SAFETY: `guard.0` is a valid Job Object handle and `info` is properly initialized
            // with exact byte size `size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()`.
            unsafe {
                SetInformationJobObject(
                    guard.0,
                    JobObjectExtendedLimitInformation,
                    &info as *const _ as *const c_void,
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            }
            .map_err(|err| {
                AppError::Mihomo(format!(
                    "Failed to configure JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: {err}"
                ))
            })?;

            Ok(guard)
        }

        pub(super) fn assign_child(&self, child: &Child) -> AppResult<()> {
            let child_handle = HANDLE(child.as_raw_handle());
            // SAFETY: Both `self.0` (Job Object) and `child_handle` (owned by live `Child`) are
            // valid kernel handles for the duration of this call.
            unsafe { AssignProcessToJobObject(self.0, child_handle) }.map_err(|err| {
                AppError::Mihomo(format!(
                    "Failed to assign mihomo process (PID {}) to Win32 Job Object: {err}",
                    child.id()
                ))
            })
        }

        pub(super) fn terminate(&self) {
            if !self.0.is_invalid() {
                // SAFETY: `self.0` is a valid Job Object handle owned by `self`.
                let _ = unsafe { TerminateJobObject(self.0, 0) };
            }
        }
    }

    impl Drop for JobObjectHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: `self.0` is exclusively owned by `self` and closed exactly once.
                let _ = unsafe { CloseHandle(self.0) };
                self.0 = HANDLE::default();
            }
        }
    }
}

/// Managed `mihomo.exe` child process bound to a Windows Job Object (`KILL_ON_JOB_CLOSE`)
/// with asynchronous log capture into both a bounded in-memory ring and `runtime/mihomo.log`.
pub struct MihomoProcess {
    child: Child,
    pid: u32,
    #[cfg(windows)]
    job: job_object::JobObjectHandle,
    log_ring: Arc<RwLock<VecDeque<String>>>,
}

impl MihomoProcess {
    /// Spawns `mihomo.exe -d <config_dir> -f <config_file>` without a console window,
    /// binds it immediately to a `KILL_ON_JOB_CLOSE` Win32 Job Object, and streams
    /// stdout/stderr asynchronously to `log_file` and a 500-line in-memory ring buffer.
    pub fn spawn(
        bin: &Path,
        config_dir: &Path,
        config_file: &Path,
        log_file: &Path,
    ) -> AppResult<Self> {
        if let Some(parent) = log_file.parent() {
            fs::create_dir_all(parent).map_err(|err| {
                AppError::Mihomo(format!(
                    "Failed to create mihomo log directory '{}': {err}",
                    parent.display()
                ))
            })?;
        }

        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(log_file)
            .map_err(|err| {
                AppError::Mihomo(format!(
                    "Failed to open mihomo log file '{}': {err}",
                    log_file.display()
                ))
            })?;
        let log_writer = Arc::new(Mutex::new(RotatingLogWriter::new(
            log_file.to_path_buf(),
            file,
            MAX_LOG_FILE_BYTES,
        )));
        let log_ring = Arc::new(RwLock::new(VecDeque::with_capacity(MAX_LOG_RING_LINES)));

        #[cfg(windows)]
        let job = job_object::JobObjectHandle::create_kill_on_close()?;

        let mut cmd = Command::new(bin);
        cmd.arg("-d")
            .arg(config_dir)
            .arg("-f")
            .arg(config_file)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(windows)]
        {
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd.spawn().map_err(|err| {
            AppError::Mihomo(format!(
                "Failed to spawn mihomo binary '{}': {err}",
                bin.display()
            ))
        })?;

        #[cfg(windows)]
        if let Err(err) = job.assign_child(&child) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }

        let pid = child.id();
        debug!(pid, bin = %bin.display(), "Spawned mihomo process");

        if let Some(stdout) = child.stdout.take() {
            spawn_log_pump(
                "mihomo-stdout",
                stdout,
                None,
                Arc::clone(&log_ring),
                Arc::clone(&log_writer),
            );
        }
        if let Some(stderr) = child.stderr.take() {
            spawn_log_pump(
                "mihomo-stderr",
                stderr,
                Some("[stderr] "),
                Arc::clone(&log_ring),
                log_writer,
            );
        }

        Ok(Self {
            child,
            pid,
            #[cfg(windows)]
            job,
            log_ring,
        })
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn is_running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    /// Returns `Some(ExitStatus)` if the managed process has exited, or `None` if still running.
    pub fn try_exit_status(&mut self) -> Option<std::process::ExitStatus> {
        match self.child.try_wait() {
            Ok(Some(status)) => Some(status),
            _ => None,
        }
    }

    /// Terminates the managed `mihomo` process (and its Job Object on Windows) and waits
    /// briefly for the OS handle to exit so bound ports are released cleanly.
    pub fn stop(&mut self) -> AppResult<()> {
        #[cfg(windows)]
        {
            self.job.terminate();
        }

        if self.is_running() {
            if let Err(err) = self.child.kill() {
                if err.kind() != std::io::ErrorKind::InvalidInput {
                    warn!(pid = self.pid, error = %err, "Failed to kill mihomo child process");
                }
            }
        }

        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => return Ok(()),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        return Err(AppError::Mihomo(format!(
                            "Timed out waiting for mihomo (PID {}) to exit",
                            self.pid
                        )));
                    }
                    thread::sleep(Duration::from_millis(25));
                }
                Err(err) => {
                    return Err(AppError::Mihomo(format!(
                        "Error waiting for mihomo (PID {}) to exit: {err}",
                        self.pid
                    )));
                }
            }
        }
    }

    /// Returns a snapshot of the most recent captured stdout/stderr lines (up to 500).
    pub fn recent_logs(&self) -> Vec<String> {
        match self.log_ring.read() {
            Ok(ring) => ring.iter().cloned().collect(),
            Err(poisoned) => poisoned.into_inner().iter().cloned().collect(),
        }
    }

    /// Returns a shared handle to the bounded in-memory log ring buffer.
    pub fn log_ring(&self) -> Arc<RwLock<VecDeque<String>>> {
        Arc::clone(&self.log_ring)
    }
}

impl Drop for MihomoProcess {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            self.job.terminate();
        }
        let _ = self.child.kill();
        let _ = self.child.try_wait();
    }
}

struct RotatingLogWriter {
    path: PathBuf,
    rotated_path: PathBuf,
    writer: Option<BufWriter<File>>,
    written_bytes: u64,
    max_bytes: u64,
    dirty: bool,
}

impl RotatingLogWriter {
    fn new(path: PathBuf, file: File, max_bytes: u64) -> Self {
        let mut rotated_os = path.as_os_str().to_os_string();
        rotated_os.push(".1");
        Self {
            path,
            rotated_path: PathBuf::from(rotated_os),
            writer: Some(BufWriter::new(file)),
            written_bytes: 0,
            max_bytes,
            dirty: false,
        }
    }

    fn write_line(&mut self, line: &str, flush_now: bool) {
        let line_bytes = (line.len() + 1) as u64;
        if self.written_bytes > 0 && self.written_bytes.saturating_add(line_bytes) > self.max_bytes
        {
            self.rotate();
        }
        if let Some(ref mut w) = self.writer {
            if writeln!(w, "{line}").is_ok() {
                self.written_bytes = self.written_bytes.saturating_add(line_bytes);
                self.dirty = true;
            }
            if flush_now && self.dirty {
                let _ = w.flush();
                self.dirty = false;
            }
        }
    }

    fn flush_if_dirty(&mut self) {
        if self.dirty {
            if let Some(ref mut w) = self.writer {
                let _ = w.flush();
            }
            self.dirty = false;
        }
    }

    fn rotate(&mut self) {
        // Close the open Windows file handle before renaming `mihomo.log` -> `mihomo.log.1`.
        if let Some(mut w) = self.writer.take() {
            let _ = w.flush();
        }
        self.dirty = false;
        self.written_bytes = 0;

        if self.path.exists() {
            let _ = fs::remove_file(&self.rotated_path);
            let _ = fs::rename(&self.path, &self.rotated_path);
        }

        match OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&self.path)
        {
            Ok(file) => {
                self.writer = Some(BufWriter::new(file));
            }
            Err(err) => {
                warn!(
                    path = %self.path.display(),
                    error = %err,
                    "Failed to reopen rotated mihomo log file"
                );
            }
        }
    }
}

fn spawn_log_pump<R: std::io::Read + Send + 'static>(
    thread_name: &'static str,
    reader: R,
    prefix: Option<&'static str>,
    log_ring: Arc<RwLock<VecDeque<String>>>,
    log_writer: Arc<Mutex<RotatingLogWriter>>,
) -> Option<thread::JoinHandle<()>> {
    let builder = thread::Builder::new().name(thread_name.to_string());
    builder
        .spawn(move || {
            let mut buf_reader = BufReader::new(reader);
            let mut byte_buf = Vec::with_capacity(512);

            loop {
                byte_buf.clear();
                let read_res = (&mut buf_reader)
                    .take(MAX_LOG_LINE_BYTES as u64)
                    .read_until(b'\n', &mut byte_buf);

                match read_res {
                    Ok(0) => break,
                    Ok(_) => {
                        let flush_now = buf_reader.buffer().is_empty();
                        let mut slice = byte_buf.as_slice();
                        while slice.last().is_some_and(|&b| b == b'\n' || b == b'\r') {
                            slice = &slice[..slice.len() - 1];
                        }

                        if slice.is_empty() {
                            if flush_now {
                                let mut writer = log_writer
                                    .lock()
                                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                                writer.flush_if_dirty();
                            }
                            continue;
                        }

                        let decoded = String::from_utf8_lossy(slice);
                        let trimmed = decoded.as_ref();
                        let formatted = match prefix {
                            Some(pfx) if !trimmed.starts_with("time=") => {
                                format!("{pfx}{trimmed}")
                            }
                            _ => trimmed.to_string(),
                        };

                        {
                            let mut ring = log_ring
                                .write()
                                .unwrap_or_else(|poisoned| poisoned.into_inner());
                            if ring.len() >= MAX_LOG_RING_LINES {
                                ring.pop_front();
                            }
                            ring.push_back(formatted.clone());
                        }

                        {
                            let mut writer = log_writer
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner());
                            writer.write_line(&formatted, flush_now);
                        }

                        if byte_buf.capacity() > MAX_LOG_LINE_BYTES * 2 {
                            byte_buf.shrink_to(MAX_LOG_LINE_BYTES);
                        }
                    }
                    Err(ref err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }

            let mut writer = log_writer
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            writer.flush_if_dirty();
        })
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mihomo_version_outputs() {
        assert_eq!(
            parse_mihomo_version("Mihomo Meta v1.19.34 windows amd64 with go1.23.4"),
            ("1.19.34".to_string(), true)
        );
        assert_eq!(
            parse_mihomo_version("Mihomo Meta v1.19.33 windows amd64"),
            ("1.19.33".to_string(), false)
        );
        assert_eq!(
            parse_mihomo_version("Mihomo Meta v1.20.0-alpha windows amd64"),
            ("1.20.0-alpha".to_string(), true)
        );
        assert_eq!(
            parse_mihomo_version("Mihomo Meta alpha-deadbeef windows amd64"),
            ("alpha-deadbeef".to_string(), false)
        );
    }

    #[test]
    fn generates_64_char_hex_secret_and_picks_free_port() {
        let s1 = generate_random_secret();
        let s2 = generate_random_secret();
        assert_eq!(s1.len(), 64);
        assert!(s1.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(s1, s2);

        let port = pick_free_local_port().expect("ephemeral port");
        assert!(port > 0);
        // Both TCP and UDP should be bindable immediately after `pick_free_local_port`.
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).expect("tcp free");
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).expect("udp free");
        drop((tcp, udp));
    }

    #[test]
    fn log_pump_survives_non_utf8_caps_long_chunks_and_rotates() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "lark-mihomo-log-test-{}-{}",
            std::process::id(),
            generate_random_secret()[..12].to_string()
        ));
        fs::create_dir_all(&tmp_dir).expect("create temp dir");
        let log_path = tmp_dir.join("mihomo.log");
        let rotated_path = tmp_dir.join("mihomo.log.1");

        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&log_path)
            .expect("open log");
        // Small 200-byte rotation threshold to exercise rotation deterministically.
        let writer = Arc::new(Mutex::new(RotatingLogWriter::new(
            log_path.clone(),
            file,
            200,
        )));
        let ring = Arc::new(RwLock::new(VecDeque::with_capacity(MAX_LOG_RING_LINES)));

        let mut payload: Vec<u8> = Vec::new();
        payload.extend_from_slice(b"first-valid-line\n");
        payload.extend_from_slice(&[b'b', b'a', b'd', b':', 0xFF, 0xFE, b'!', b'\n']);
        payload.extend_from_slice(&vec![b'X'; MAX_LOG_LINE_BYTES + 128]);
        payload.push(b'\n');
        payload.extend_from_slice(b"after-non-utf8-and-rotation\n");

        let handle = spawn_log_pump(
            "mihomo-test-pump",
            std::io::Cursor::new(payload),
            Some("[stderr] "),
            Arc::clone(&ring),
            Arc::clone(&writer),
        )
        .expect("spawn pump");
        handle.join().expect("join pump");

        let lines: Vec<String> = ring.read().unwrap().iter().cloned().collect();
        // 1: first-valid-line, 2: bad:!, 3: 16KB chunk of X, 4: 128B chunk of X, 5: after-non-utf8-and-rotation
        assert_eq!(lines.len(), 5);
        assert_eq!(lines[0], "[stderr] first-valid-line");
        assert!(lines[1].starts_with("[stderr] bad:"));
        assert_eq!(lines[4], "[stderr] after-non-utf8-and-rotation");

        assert!(rotated_path.is_file(), "expected rotated mihomo.log.1");
        let current_contents = fs::read_to_string(&log_path).expect("read current log");
        assert!(current_contents.contains("after-non-utf8-and-rotation"));

        drop(writer);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn rotate_resets_counter_and_preserves_rotated_log_when_active_file_missing() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "lark-mihomo-rotate-guard-{}-{}",
            std::process::id(),
            &generate_random_secret()[..12]
        ));
        fs::create_dir_all(&tmp_dir).expect("create temp dir");
        let log_path = tmp_dir.join("mihomo.log");
        let rotated_path = tmp_dir.join("mihomo.log.1");

        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&log_path)
            .expect("open log");
        let mut writer = RotatingLogWriter::new(log_path.clone(), file, 16);

        // Simulate a prior rotation whose active log file was moved to `.1` and failed to reopen.
        writer.writer = None;
        writer.written_bytes = 64;
        fs::remove_file(&log_path).expect("remove active log");
        fs::write(&rotated_path, b"precious-previous-log\n").expect("write rotated log");

        // Simulate a transient reopen error (parent directory unavailable) while `.1` already exists:
        // `rotate()` must reset `written_bytes` to 0 and leave `mihomo.log.1` intact across subsequent writes.
        writer.path = tmp_dir.join("missing-subdir").join("mihomo.log");
        writer.rotate();
        assert!(writer.writer.is_none());
        assert_eq!(writer.written_bytes, 0);
        writer.write_line("line-while-reopen-failed", true);
        assert_eq!(
            fs::read_to_string(&rotated_path).expect("rotated log preserved"),
            "precious-previous-log\n"
        );

        drop(writer);
        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
