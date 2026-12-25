//! Line-level and structured helpers that keep `reality-opts.short-id` quoted as a YAML string.
//! Prevents `serde_yaml` from stripping leading zeros or parsing numeric-looking hex IDs as integers.

use serde_json::{Map, Value};
use serde_yaml::Value as YamlValue;

/// Ensures every `short-id:` scalar line in rendered YAML is double-quoted
/// (e.g., `short-id: "00a1b2"`, `short-id: "01234567"`, `short-id: "78901234"`).
pub fn ensure_quoted_short_id_lines(yaml: &str) -> String {
    let trailing_newline = yaml.ends_with('\n');
    let mut out = String::with_capacity(yaml.len() + 16);

    for (idx, line) in yaml.lines().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        if let Some(rewritten) = rewrite_short_id_line_quoted(line) {
            out.push_str(&rewritten);
        } else {
            out.push_str(line);
        }
    }

    if trailing_newline {
        out.push('\n');
    }
    out
}

/// Pre-quotes unquoted `short-id:` scalar values in raw user YAML before `serde_yaml`
/// parses them so leading zeros (e.g. `short-id: 01234567`) are never stripped as integers.
pub(super) fn prequote_short_id_in_yaml_input(yaml: &str) -> String {
    let trailing_newline = yaml.ends_with('\n');
    let mut out = String::with_capacity(yaml.len() + 16);

    for (idx, line) in yaml.lines().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        if let Some(rewritten) = prequote_single_short_id_line(line) {
            out.push_str(&rewritten);
        } else if let Some(rewritten) = prequote_flow_short_id_in_line(line) {
            out.push_str(&rewritten);
        } else {
            out.push_str(line);
        }
    }

    if trailing_newline {
        out.push('\n');
    }
    out
}

pub(super) fn normalize_reality_short_id(extra: &mut Map<String, Value>) {
    let Some(Value::Object(reality)) = extra.get_mut("reality-opts") else {
        return;
    };
    let Some(sid_val) = reality.get_mut("short-id") else {
        return;
    };
    match sid_val {
        Value::String(_) => {}
        Value::Number(n) => {
            *sid_val = Value::String(n.to_string());
        }
        Value::Null => {
            *sid_val = Value::String(String::new());
        }
        Value::Bool(b) => {
            *sid_val = Value::String(b.to_string());
        }
        _ => {}
    }
}

fn rewrite_short_id_line_quoted(line: &str) -> Option<String> {
    let (prefix, after_key) = split_short_id_key_prefix(line)?;
    let raw_val = after_key.trim();

    if raw_val.is_empty() || raw_val == "~" || raw_val == "null" {
        return Some(format!("{prefix}short-id: \"\""));
    }

    if matches!(raw_val.chars().next(), Some('|' | '>' | '[' | '{')) {
        return None;
    }

    let decoded = if raw_val.starts_with('"') || raw_val.starts_with('\'') {
        match serde_yaml::from_str::<YamlValue>(raw_val) {
            Ok(YamlValue::String(s)) => s,
            Ok(YamlValue::Number(n)) => n.to_string(),
            Ok(YamlValue::Bool(b)) => b.to_string(),
            Ok(YamlValue::Null) => String::new(),
            _ => return None,
        }
    } else {
        // Preserve unquoted hex short-ids verbatim so YAML 1.2 scalars like `0e1234`,
        // `0x12`, `01234567`, or `true` are never coerced into floats/ints/bools.
        let scalar = match raw_val.find(" #") {
            Some(pos) => raw_val[..pos].trim_end(),
            None => raw_val,
        };
        scalar.to_string()
    };

    Some(format!("{prefix}short-id: {}", quote_yaml_double(&decoded)))
}

fn prequote_single_short_id_line(line: &str) -> Option<String> {
    let (prefix, after_key) = split_short_id_key_prefix(line)?;
    let trimmed = after_key.trim();

    if trimmed.is_empty() {
        return None;
    }
    if matches!(trimmed.chars().next(), Some('"' | '\'' | '|' | '>' | '[' | '{' | '#')) {
        return None;
    }

    // Separate optional trailing inline comment (` # ...`) if present.
    let (scalar, comment) = match trimmed.find(" #") {
        Some(pos) => (trimmed[..pos].trim_end(), &trimmed[pos..]),
        None => (trimmed, ""),
    };

    if scalar.is_empty() || scalar == "~" || scalar == "null" {
        return None;
    }

    Some(format!("{prefix}short-id: {}{comment}", quote_yaml_double(scalar)))
}

fn split_short_id_key_prefix(line: &str) -> Option<(&str, &str)> {
    let indent_len = line.len() - line.trim_start_matches([' ', '\t']).len();
    let rest = &line[indent_len..];

    if let Some(after) = rest.strip_prefix("short-id:") {
        if after.is_empty() || after.starts_with([' ', '\t']) {
            return Some((&line[..indent_len], after));
        }
    }

    if let Some(after_dash) = rest.strip_prefix("- short-id:") {
        if after_dash.is_empty() || after_dash.starts_with([' ', '\t']) {
            return Some((&line[..indent_len + 2], after_dash));
        }
    }

    None
}

/// Pre-quote unquoted `short-id:` scalars inside flow-style YAML mappings such as
/// `- {name: N, type: vless, reality-opts: {public-key: ..., short-id: 01234567}}`,
/// while ignoring matches inside single/double-quoted strings or `#` comments.
fn prequote_flow_short_id_in_line(line: &str) -> Option<String> {
    if !line.contains("short-id:") {
        return None;
    }
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len() + 8);
    let mut i = 0usize;
    let mut changed = false;
    let mut in_single_quote = false;
    let mut in_double_quote = false;

    while i < bytes.len() {
        if in_single_quote {
            i = advance_single_quoted(line, i, &mut out, &mut in_single_quote)?;
            continue;
        }
        if in_double_quote {
            i = advance_double_quoted(line, i, &mut out, &mut in_double_quote)?;
            continue;
        }
        if bytes[i] == b'\'' {
            in_single_quote = true;
            out.push('\'');
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            in_double_quote = true;
            out.push('"');
            i += 1;
            continue;
        }
        if bytes[i] == b'#' && (i == 0 || matches!(bytes[i - 1], b' ' | b'\t')) {
            out.push_str(&line[i..]);
            break;
        }
        if let Some(next_i) = try_rewrite_flow_short_id(line, i, &mut out) {
            i = next_i;
            changed = true;
            continue;
        }
        let ch = line[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }

    changed.then_some(out)
}

fn advance_single_quoted(line: &str, i: usize, out: &mut String, in_single_quote: &mut bool) -> Option<usize> {
    let bytes = line.as_bytes();
    if bytes[i] == b'\'' {
        if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
            out.push_str("''");
            return Some(i + 2);
        }
        *in_single_quote = false;
        out.push('\'');
        return Some(i + 1);
    }
    let ch = line[i..].chars().next()?;
    out.push(ch);
    Some(i + ch.len_utf8())
}

fn advance_double_quoted(line: &str, i: usize, out: &mut String, in_double_quote: &mut bool) -> Option<usize> {
    let bytes = line.as_bytes();
    if bytes[i] == b'\\' && i + 1 < bytes.len() {
        out.push('\\');
        let ch = line[i + 1..].chars().next()?;
        out.push(ch);
        return Some(i + 1 + ch.len_utf8());
    }
    if bytes[i] == b'"' {
        *in_double_quote = false;
        out.push('"');
        return Some(i + 1);
    }
    let ch = line[i..].chars().next()?;
    out.push(ch);
    Some(i + ch.len_utf8())
}

fn try_rewrite_flow_short_id(line: &str, i: usize, out: &mut String) -> Option<usize> {
    const NEEDLE: &[u8] = b"short-id:";
    let bytes = line.as_bytes();
    if !bytes[i..].starts_with(NEEDLE) {
        return None;
    }
    let prev_ok = i == 0 || matches!(bytes[i - 1], b' ' | b'\t' | b'{' | b',' | b'[');
    if !prev_ok {
        return None;
    }

    let mut val_start = i + NEEDLE.len();
    while val_start < bytes.len() && matches!(bytes[val_start], b' ' | b'\t') {
        val_start += 1;
    }
    if val_start >= bytes.len() || matches!(bytes[val_start], b'"' | b'\'' | b',' | b'}' | b']' | b'#') {
        return None;
    }

    let mut val_end = val_start;
    while val_end < bytes.len()
        && !matches!(bytes[val_end], b',' | b'}' | b']')
        && !(bytes[val_end] == b'#' && matches!(bytes[val_end - 1], b' ' | b'\t'))
    {
        val_end += 1;
    }
    let scalar = line[val_start..val_end].trim_end();
    if scalar.is_empty() || scalar == "~" || scalar == "null" {
        return None;
    }

    out.push_str(&line[i..val_start]);
    out.push_str(&quote_yaml_double(scalar));
    out.push_str(&line[val_start + scalar.len()..val_end]);
    Some(val_end)
}

fn quote_yaml_double(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| {
        let escaped = s
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
            .replace('\r', "\\r")
            .replace('\t', "\\t");
        format!("\"{escaped}\"")
    })
}
