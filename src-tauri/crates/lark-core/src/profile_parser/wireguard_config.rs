//! Parser for INI-style WireGuard / AmneziaWG `[Interface]` and `[Peer]` config blocks.

use serde_json::{Map, Number as JsonNumber, Value};

use crate::error::{AppError, AppResult};
use crate::models::Profile;

use super::import::{make_profile, ProfileDraft};
use super::uri_authority::parse_host_port;
use super::uri_query::{parse_scalar_value, to_kebab_case};
use super::wireguard::{
    default_wg_dns, insert_awg_option, parse_wg_addresses, parse_wg_dns_ip_literals, parse_wg_mtu, parse_wg_reserved,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum WgSection {
    None,
    Interface,
    Peer,
}

#[derive(Default)]
struct WgInterfaceBlock {
    private_key: Option<String>,
    ip_v4: Option<String>,
    ip_v6: Option<String>,
    dns_entries: Vec<Value>,
    mtu: Option<u16>,
    reserved: Option<Vec<Value>>,
    awg_opts: Map<String, Value>,
}

#[derive(Default)]
struct WgPeerBlock {
    public_key: Option<String>,
    preshared_key: Option<String>,
    endpoint: Option<(String, u16)>,
    keepalive: Option<u16>,
    reserved: Option<Vec<Value>>,
    extra_fields: Map<String, Value>,
}

impl WgPeerBlock {
    fn is_complete(&self) -> bool {
        self.public_key.is_some() && self.endpoint.is_some()
    }
}

pub(super) fn looks_like_wireguard_conf(text: &str) -> bool {
    let mut has_interface = false;
    let mut has_peer_or_key = false;

    for raw_line in text.lines() {
        let t = strip_wg_inline_comment(raw_line).trim();
        if t.eq_ignore_ascii_case("[interface]") {
            has_interface = true;
        } else if t.eq_ignore_ascii_case("[peer]") {
            has_peer_or_key = true;
        } else if let Some((k, _)) = t.split_once('=') {
            if k.trim().eq_ignore_ascii_case("privatekey") {
                has_peer_or_key = true;
            }
        }
    }

    has_interface && has_peer_or_key
}

pub(super) fn parse_wireguard_config(text: &str, name_hint: Option<&str>, source_format: &str) -> AppResult<Profile> {
    let (iface, mut peers) = parse_wg_conf_blocks(text)?;

    let private_key = iface
        .private_key
        .ok_or_else(|| AppError::ProfileParse("WireGuard .conf is missing [Interface] PrivateKey".to_string()))?;
    if iface.ip_v4.is_none() && iface.ip_v6.is_none() {
        return Err(AppError::ProfileParse(
            "WireGuard .conf is missing valid [Interface] Address".to_string(),
        ));
    }

    let chosen_peer = match peers.iter().position(WgPeerBlock::is_complete) {
        Some(idx) => peers.swap_remove(idx),
        None => peers.into_iter().next().unwrap_or_default(),
    };
    let public_key = chosen_peer
        .public_key
        .ok_or_else(|| AppError::ProfileParse("WireGuard .conf is missing [Peer] PublicKey".to_string()))?;
    let (server, port) = chosen_peer
        .endpoint
        .ok_or_else(|| AppError::ProfileParse("WireGuard .conf is missing [Peer] Endpoint".to_string()))?;

    let mut extra = Map::new();
    extra.insert("private-key".to_string(), Value::String(private_key));
    extra.insert("public-key".to_string(), Value::String(public_key));
    extra.insert("udp".to_string(), Value::Bool(true));
    extra.insert("remote-dns-resolve".to_string(), Value::Bool(true));

    if let Some(psk) = chosen_peer.preshared_key {
        extra.insert("pre-shared-key".to_string(), Value::String(psk));
    }
    if let Some(ip4) = iface.ip_v4 {
        extra.insert("ip".to_string(), Value::String(ip4));
    }
    let supports_ipv6 = if let Some(ip6) = iface.ip_v6 {
        extra.insert("ipv6".to_string(), Value::String(ip6));
        true
    } else {
        false
    };

    extra.insert("dns".to_string(), Value::Array(default_wg_dns(iface.dns_entries)));
    if let Some(m) = iface.mtu {
        extra.insert("mtu".to_string(), Value::Number(JsonNumber::from(m)));
    }
    if let Some(ka) = chosen_peer.keepalive {
        extra.insert("persistent-keepalive".to_string(), Value::Number(JsonNumber::from(ka)));
    }
    if let Some(res) = chosen_peer.reserved.or(iface.reserved) {
        extra.insert("reserved".to_string(), Value::Array(res));
    }
    for (k, v) in chosen_peer.extra_fields {
        extra.entry(k).or_insert(v);
    }

    let is_awg = !iface.awg_opts.is_empty();
    if is_awg {
        extra.insert("amnezia-wg-option".to_string(), Value::Object(iface.awg_opts));
    }

    let default_name = if is_awg {
        format!("AmneziaWG {server}")
    } else {
        format!("WireGuard {server}")
    };
    let name = name_hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or(default_name);

    Ok(make_profile(ProfileDraft {
        name,
        protocol: "wireguard",
        server,
        port,
        supports_ipv6,
        source_format,
        extra_fields: extra,
    }))
}

/// Strips inline `#` or `;` comments from a WireGuard/AmneziaWG `.conf` line while preserving
/// any characters inside `<...>` AmneziaWG CPS tags or quoted values.
fn strip_wg_inline_comment(line: &str) -> &str {
    let mut angle_depth = 0usize;
    let mut active_quote: Option<char> = None;
    let mut escaped = false;

    for (idx, ch) in line.char_indices() {
        if let Some(q) = active_quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                active_quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' if angle_depth == 0 => active_quote = Some(ch),
            '<' => angle_depth += 1,
            '>' => angle_depth = angle_depth.saturating_sub(1),
            '#' | ';' if angle_depth == 0 => return line[..idx].trim_end(),
            _ => {}
        }
    }
    line
}

fn parse_wg_conf_blocks(text: &str) -> AppResult<(WgInterfaceBlock, Vec<WgPeerBlock>)> {
    let mut section = WgSection::None;
    let mut iface = WgInterfaceBlock::default();
    let mut peers: Vec<WgPeerBlock> = Vec::new();
    let mut current_peer: Option<WgPeerBlock> = None;

    for raw_line in text.lines() {
        let line = strip_wg_inline_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        if let Some(sec_raw) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if let Some(peer) = current_peer.take() {
                peers.push(peer);
            }
            let sec_name = sec_raw.trim();
            if sec_name.eq_ignore_ascii_case("interface") {
                section = WgSection::Interface;
            } else if sec_name.eq_ignore_ascii_case("peer") {
                section = WgSection::Peer;
                current_peer = Some(WgPeerBlock::default());
            } else {
                section = WgSection::None;
            }
            continue;
        }

        let Some((raw_key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        let val = raw_val.trim();
        if key.is_empty() || val.is_empty() {
            continue;
        }

        match section {
            WgSection::Interface => apply_wg_interface_field(&mut iface, key, val)?,
            WgSection::Peer => {
                let peer = current_peer.get_or_insert_with(WgPeerBlock::default);
                apply_wg_peer_field(peer, key, val)?;
            }
            WgSection::None => {}
        }
    }
    if let Some(peer) = current_peer.take() {
        peers.push(peer);
    }

    Ok((iface, peers))
}

fn apply_wg_interface_field(iface: &mut WgInterfaceBlock, key: &str, val: &str) -> AppResult<()> {
    let key_lower = key.to_ascii_lowercase();
    match key_lower.as_str() {
        "privatekey" => iface.private_key = Some(val.to_string()),
        "address" => {
            let addrs = parse_wg_addresses(val)?;
            if iface.ip_v4.is_none() {
                iface.ip_v4 = addrs.ipv4;
            }
            if iface.ip_v6.is_none() {
                iface.ip_v6 = addrs.ipv6;
            }
        }
        "dns" => iface.dns_entries.extend(parse_wg_dns_ip_literals(val)),
        "mtu" => iface.mtu = Some(parse_wg_mtu(val)?),
        "reserved" => iface.reserved = parse_wg_reserved(val),
        _ if is_ignored_wg_interface_key(&key_lower) => {}
        _ => insert_awg_option(&mut iface.awg_opts, key, val),
    }
    Ok(())
}

fn apply_wg_peer_field(peer: &mut WgPeerBlock, key: &str, val: &str) -> AppResult<()> {
    let key_lower = key.to_ascii_lowercase();
    match key_lower.as_str() {
        "publickey" => peer.public_key = Some(val.to_string()),
        "presharedkey" => peer.preshared_key = Some(val.to_string()),
        "endpoint" => peer.endpoint = Some(parse_host_port(val)?),
        "persistentkeepalive" => {
            let parsed: u16 = val
                .parse()
                .map_err(|_| AppError::ProfileParse(format!("Invalid PersistentKeepalive value '{val}'")))?;
            peer.keepalive = Some(parsed);
        }
        "allowedips" => {}
        "reserved" => peer.reserved = parse_wg_reserved(val),
        _ => {
            peer.extra_fields.insert(to_kebab_case(key), parse_scalar_value(val));
        }
    }
    Ok(())
}

fn is_ignored_wg_interface_key(key_lower: &str) -> bool {
    let normalized = key_lower.replace(['-', '_'], "");
    matches!(
        normalized.as_str(),
        "listenport"
            | "table"
            | "preup"
            | "postup"
            | "predown"
            | "postdown"
            | "saveconfig"
            | "fwmark"
            | "includedapplications"
            | "excludedapplications"
            | "name"
            | "description"
            | "blockuntunneledtraffic"
            | "netshield"
            | "moderatenat"
    )
}
