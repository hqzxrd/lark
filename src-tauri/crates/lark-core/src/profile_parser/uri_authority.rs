//! URI authority parsing, host/port extraction, IPv6 bracket handling, and unencoded `/` escaping.
//! Tolerates raw slashes in userinfo without confusing `@` in paths for the userinfo delimiter.

use std::net::{Ipv4Addr, Ipv6Addr};

use url::Url;

use crate::error::{AppError, AppResult};

use super::uri_query::percent_decode;

/// Locates `(userinfo_at_pos, authority_end_pos)` within the URI slice after `scheme://`
/// and before `?`/`#`, tolerating unencoded `/` in userinfo while never mistaking an `@`
/// inside the URL path for the userinfo delimiter.
pub(super) fn find_authority_bounds(before_qf: &str, allow_port_spec: bool) -> (Option<usize>, usize) {
    let first_slash = before_qf.find('/').unwrap_or(before_qf.len());
    let before_first_slash = &before_qf[..first_slash];

    if let Some(at_pos) = before_first_slash.rfind('@') {
        let host_part = &before_first_slash[at_pos + 1..];
        if first_slash == before_qf.len()
            || looks_like_host_with_port(host_part, allow_port_spec)
            || looks_like_bare_host(host_part)
        {
            return (Some(at_pos), first_slash);
        }
    }

    if first_slash == before_qf.len()
        || !before_qf.contains('@')
        || looks_like_host_with_port(before_first_slash, allow_port_spec)
    {
        return (None, first_slash);
    }

    let prefix_is_bare_host = looks_like_bare_host(before_first_slash);
    for (rel_idx, ch) in before_qf[first_slash..].char_indices() {
        if ch != '@' {
            continue;
        }
        let at_pos = first_slash + rel_idx;
        let after_at = &before_qf[at_pos + 1..];
        let host_len = after_at.find('/').unwrap_or(after_at.len());
        let host_part = &after_at[..host_len];
        let is_valid_host = looks_like_host_with_port(host_part, allow_port_spec)
            || (!prefix_is_bare_host && looks_like_bare_host(host_part));
        if is_valid_host {
            return (Some(at_pos), at_pos + 1 + host_len);
        }
    }

    (None, first_slash)
}

pub(super) fn encode_unencoded_userinfo_slashes(uri: &str) -> String {
    let Some(scheme_pos) = uri.find("://") else {
        return uri.to_string();
    };
    let after_scheme = &uri[scheme_pos + 3..];
    let qf_end = after_scheme.find(['?', '#']).unwrap_or(after_scheme.len());
    let before_qf = &after_scheme[..qf_end];

    let (Some(at_pos), _) = find_authority_bounds(before_qf, false) else {
        return uri.to_string();
    };
    let userinfo = &before_qf[..at_pos];
    if !userinfo.contains('/') {
        return uri.to_string();
    }

    format!(
        "{}{}{}",
        &uri[..scheme_pos + 3],
        userinfo.replace('/', "%2F"),
        &after_scheme[at_pos..]
    )
}

pub(super) fn is_ipv6_literal(server: &str) -> bool {
    strip_ipv6_brackets(server.trim()).parse::<Ipv6Addr>().is_ok()
}

pub(super) fn extract_url_host(url: &Url) -> AppResult<String> {
    let raw = url
        .host_str()
        .ok_or_else(|| AppError::ProfileParse("URI is missing server host".to_string()))?;
    let clean = strip_ipv6_brackets(raw);
    if clean.is_empty() {
        return Err(AppError::ProfileParse("URI server host is empty".to_string()));
    }
    Ok(clean)
}

/// Returns the URI port, rejecting explicit port `0` (`host:0`).
pub(super) fn extract_url_port(url: &Url, default_port: u16) -> AppResult<u16> {
    match url.port() {
        Some(0) => Err(AppError::ProfileParse(
            "URI port must be in range 1..=65535".to_string(),
        )),
        Some(port) => Ok(port),
        None => Ok(default_port),
    }
}

pub(super) fn strip_ipv6_brackets(host: &str) -> String {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
        .to_string()
}

pub(super) fn parse_host_port(raw: &str) -> AppResult<(String, u16)> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| AppError::ProfileParse(format!("Unclosed IPv6 bracket in endpoint '{trimmed}'")))?;
        let port_str = after
            .strip_prefix(':')
            .ok_or_else(|| AppError::ProfileParse(format!("Missing port in IPv6 endpoint '{trimmed}'")))?;
        return finalize_host_port(host, port_str, trimmed);
    }

    let (host, port_str) = trimmed
        .rsplit_once(':')
        .ok_or_else(|| AppError::ProfileParse(format!("Endpoint '{trimmed}' must be in host:port format")))?;
    if host.contains(':') {
        return Err(AppError::ProfileParse(format!(
            "IPv6 endpoint '{trimmed}' must enclose address in brackets: [addr]:port"
        )));
    }
    finalize_host_port(host, port_str, trimmed)
}

pub(super) fn extract_userinfo_password(url: &Url) -> String {
    let user = percent_decode(url.username());
    match url.password() {
        Some(pass) => format!("{user}:{}", percent_decode(pass)),
        None => user,
    }
}

pub(super) fn extract_uri_name(url: &Url, fallback: &str) -> String {
    url.fragment()
        .map(percent_decode)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback.to_string())
}

fn finalize_host_port(host: &str, port_str: &str, raw_endpoint: &str) -> AppResult<(String, u16)> {
    let port: u16 = port_str
        .parse()
        .map_err(|_| AppError::ProfileParse(format!("Invalid port '{port_str}' in endpoint '{raw_endpoint}'")))?;
    let host_clean = host.trim();
    if host_clean.is_empty() || host_clean.chars().any(|c| c.is_whitespace() || c.is_control()) || port == 0 {
        return Err(AppError::ProfileParse(format!("Invalid endpoint '{raw_endpoint}'")));
    }
    Ok((host_clean.to_string(), port))
}

fn looks_like_hostname_chars(host: &str) -> bool {
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    !trimmed.is_empty()
        && trimmed
            .split('.')
            .all(|label| !label.is_empty() && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

fn looks_like_port_or_spec(port_str: &str, allow_port_spec: bool) -> bool {
    if port_str.parse::<u16>().is_ok_and(|p| p > 0) {
        return true;
    }
    if !allow_port_spec || (!port_str.contains('-') && !port_str.contains(',')) {
        return false;
    }
    let mut any = false;
    for part in port_str.split(',') {
        if part.is_empty() {
            return false;
        }
        any = true;
        if let Some((start, end)) = part.split_once('-') {
            if !start.parse::<u16>().is_ok_and(|p| p > 0) || !end.parse::<u16>().is_ok_and(|p| p > 0) {
                return false;
            }
        } else if !part.parse::<u16>().is_ok_and(|p| p > 0) {
            return false;
        }
    }
    any
}

fn looks_like_host_with_port(s: &str, allow_port_spec: bool) -> bool {
    if let Some(rest) = s.strip_prefix('[') {
        let Some((ip_part, after)) = rest.split_once(']') else {
            return false;
        };
        let Some(port_str) = after.strip_prefix(':') else {
            return false;
        };
        return ip_part.parse::<Ipv6Addr>().is_ok() && looks_like_port_or_spec(port_str, allow_port_spec);
    }
    let Some((host, port_str)) = s.rsplit_once(':') else {
        return false;
    };
    !host.contains(':') && looks_like_hostname_chars(host) && looks_like_port_or_spec(port_str, allow_port_spec)
}

fn looks_like_bare_host(s: &str) -> bool {
    if let Some(inner) = s.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
        return inner.parse::<Ipv6Addr>().is_ok();
    }
    if s.parse::<Ipv4Addr>().is_ok() || s.eq_ignore_ascii_case("localhost") {
        return true;
    }
    s.contains('.') && looks_like_hostname_chars(s)
}
