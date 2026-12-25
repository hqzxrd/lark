//! Bounded line-ring buffer and rotating file writer for `mihomo` stdout/stderr streams.
//!
//! Caps single-line reads at `MAX_LOG_LINE_BYTES` to prevent unbounded memory growth.

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::thread;

use tracing::warn;

use crate::sync::{MutexExt, RwLockExt};

use super::MAX_LOG_RING_LINES;

/// Maximum bytes read per single log chunk/line to prevent unbounded RAM growth on newline-free output.
pub(crate) const MAX_LOG_LINE_BYTES: usize = 16 * 1024;

/// Maximum size in bytes of `runtime/mihomo.log` before rotating to `mihomo.log.1`.
pub(super) const MAX_LOG_FILE_BYTES: u64 = 10 * 1024 * 1024;

/// Prefix emitted by `mihomo` structured log lines (used to avoid double-prefixing stderr).
const MIHOMO_STRUCTURED_TIME_PREFIX: &str = "time=";
/// Prefix attached to unstructured lines captured from `mihomo` stderr.
pub(super) const STDERR_LINE_PREFIX: &str = "[stderr] ";

pub(crate) struct RotatingLogWriter {
    pub(crate) path: PathBuf,
    rotated_path: PathBuf,
    pub(crate) writer: Option<BufWriter<File>>,
    pub(crate) written_bytes: u64,
    max_bytes: u64,
    dirty: bool,
}

impl RotatingLogWriter {
    pub(crate) fn new(path: PathBuf, file: File, max_bytes: u64) -> Self {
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

    pub(crate) fn write_line(&mut self, line: &str, flush_now: bool) {
        let line_bytes = (line.len() + 1) as u64;
        if self.written_bytes > 0 && self.written_bytes.saturating_add(line_bytes) > self.max_bytes {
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

    pub(crate) fn rotate(&mut self) {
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

pub(crate) fn spawn_log_pump<R: Read + Send + 'static>(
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
                        process_log_bytes(&byte_buf, prefix, flush_now, &log_ring, &log_writer);
                        if byte_buf.capacity() > MAX_LOG_LINE_BYTES * 2 {
                            byte_buf.shrink_to(MAX_LOG_LINE_BYTES);
                        }
                    }
                    Err(ref err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }

            let mut writer = log_writer.lock_unpoisoned();
            writer.flush_if_dirty();
        })
        .ok()
}

fn process_log_bytes(
    byte_buf: &[u8],
    prefix: Option<&'static str>,
    flush_now: bool,
    log_ring: &Arc<RwLock<VecDeque<String>>>,
    log_writer: &Arc<Mutex<RotatingLogWriter>>,
) {
    let mut slice = byte_buf;
    while slice.last().is_some_and(|&b| b == b'\n' || b == b'\r') {
        slice = &slice[..slice.len() - 1];
    }

    if slice.is_empty() {
        if flush_now {
            let mut writer = log_writer.lock_unpoisoned();
            writer.flush_if_dirty();
        }
        return;
    }

    let decoded = String::from_utf8_lossy(slice);
    let trimmed = decoded.as_ref();
    let formatted = match prefix {
        Some(pfx) if !trimmed.starts_with(MIHOMO_STRUCTURED_TIME_PREFIX) => {
            format!("{pfx}{trimmed}")
        }
        _ => trimmed.to_string(),
    };

    {
        let mut ring = log_ring.write_unpoisoned();
        if ring.len() >= MAX_LOG_RING_LINES {
            ring.pop_front();
        }
        ring.push_back(formatted.clone());
    }

    let mut writer = log_writer.lock_unpoisoned();
    writer.write_line(&formatted, flush_now);
}
