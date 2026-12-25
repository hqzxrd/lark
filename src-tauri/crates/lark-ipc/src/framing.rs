use serde::{Deserialize, Serialize};

use crate::constants::{EXE_EXTENSION, MAX_TEST_PIPE_SUFFIX_LEN, TEST_PIPE_PREFIX};

/// Encodes an IPC message as newline-delimited JSON.
pub fn encode_message<T: Serialize>(value: &T) -> Result<Vec<u8>, serde_json::Error> {
    let mut bytes = serde_json::to_vec(value)?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Decodes a single newline-delimited JSON IPC message frame.
pub fn decode_message<T: for<'de> Deserialize<'de>>(line: &[u8]) -> Result<T, serde_json::Error> {
    serde_json::from_slice(line)
}

/// Validates an isolated test-pipe name (`\\.\pipe\lark-test-<alnum/_/- only>`),
/// used exclusively by `--features test-hooks` so it can never target the production pipe.
pub fn is_valid_test_pipe_name(pipe: &str) -> bool {
    let Some(rest) = pipe.strip_prefix(TEST_PIPE_PREFIX) else {
        return false;
    };
    !rest.is_empty()
        && rest.len() <= MAX_TEST_PIPE_SUFFIX_LEN
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Extracts the executable path from a Windows service `BinaryPathName` / command line.
pub fn extract_exe_from_command_line(cmd: &str) -> Option<String> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return None;
    }
    let path_str = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next()?
    } else {
        let lower = trimmed.to_ascii_lowercase();
        let mut found_exe = None;
        let mut search_from = 0usize;
        while let Some(rel) = lower[search_from..].find(EXE_EXTENSION) {
            let end = search_from + rel + EXE_EXTENSION.len();
            if end == trimmed.len() || trimmed[end..].starts_with(|c: char| c.is_ascii_whitespace()) {
                found_exe = Some(&trimmed[..end]);
                break;
            }
            search_from = end;
        }
        found_exe.or_else(|| trimmed.split_whitespace().next())?
    };
    let clean = path_str.trim();
    (!clean.is_empty()).then(|| clean.to_string())
}
