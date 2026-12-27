//! Managed `mihomo` child process with Job Object teardown, health probing, and log capture.

mod discovery;
#[cfg(windows)]
mod job_object;
mod log_pump;

#[cfg(not(test))]
use self::log_pump::{spawn_log_pump, RotatingLogWriter};
#[cfg(test)]
pub(crate) use self::log_pump::{spawn_log_pump, RotatingLogWriter, MAX_LOG_LINE_BYTES};
use self::log_pump::{MAX_LOG_FILE_BYTES, STDERR_LINE_PREFIX};

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use tracing::{debug, warn};

use crate::sync::RwLockExt;
use lark_core::error::{AppError, AppResult};

pub use self::discovery::{
    generate_random_secret, parse_mihomo_version, pick_free_local_port, probe_version, resolve_mihomo_binary,
    MihomoVersion,
};

/// Win32 `CREATE_NO_WINDOW` process creation flag.
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Minimum required mihomo version for modern protocol features (e.g. AWG 3.1, Reality PQ).
pub const MIN_MIHOMO_VERSION: (u32, u32, u32) = (1, 19, 34);

/// Maximum number of log lines retained in the in-memory ring buffer.
pub const MAX_LOG_RING_LINES: usize = 500;

const STOP_WAIT_TIMEOUT: Duration = Duration::from_secs(3);
const STOP_POLL_INTERVAL: Duration = Duration::from_millis(25);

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
    pub fn spawn(bin: &Path, config_dir: &Path, config_file: &Path, log_file: &Path) -> AppResult<Self> {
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

        let mut child = cmd
            .spawn()
            .map_err(|err| AppError::Mihomo(format!("Failed to spawn mihomo binary '{}': {err}", bin.display())))?;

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
                Some(STDERR_LINE_PREFIX),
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

        let deadline = Instant::now() + STOP_WAIT_TIMEOUT;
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
                    thread::sleep(STOP_POLL_INTERVAL);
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
        self.log_ring.read_unpoisoned().iter().cloned().collect()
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
