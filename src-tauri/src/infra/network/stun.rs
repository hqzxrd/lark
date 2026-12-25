//! RFC 5389 STUN Binding Request builder and response parser used by UDP diagnostics.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub(crate) const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const STUN_BINDING_REQUEST: u16 = 0x0001;
pub(crate) const STUN_BINDING_SUCCESS: u16 = 0x0101;
const STUN_ATTR_MAPPED_ADDRESS: u16 = 0x0001;
pub(crate) const STUN_ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
pub(crate) const STUN_ATTR_SOFTWARE: u16 = 0x8022;
pub(crate) const STUN_ATTR_PADDING_OPT: u16 = 0x80FF;

/// Constructs an RFC 5389 STUN Binding Request padded to at least `target_payload_len` bytes
/// (minimum 20, rounded up to 4-byte STUN boundary). Keeps `SOFTWARE` (`0x8022`) <= 64 bytes
/// per RFC 5389 §15.10 and pads remaining space with comprehension-optional unknown attributes
/// (`0x80FF`) in chunks <= 512 bytes each.
pub(crate) fn build_stun_binding_request(tx_id: &[u8; 12], target_payload_len: usize) -> Vec<u8> {
    const MAX_PAD_CHUNK_TLV_BYTES: usize = 512;
    let aligned_len = (target_payload_len.max(20) + 3) & !3;
    let attr_total = aligned_len.saturating_sub(20);
    let mut pkt = Vec::with_capacity(aligned_len);

    pkt.extend_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    pkt.extend_from_slice(&(attr_total as u16).to_be_bytes());
    pkt.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt.extend_from_slice(tx_id);

    let mut remaining = attr_total;
    if remaining >= 4 {
        let label = b"Lark-UDP-Probe";
        if remaining >= 20 {
            pkt.extend_from_slice(&STUN_ATTR_SOFTWARE.to_be_bytes());
            pkt.extend_from_slice(&(label.len() as u16).to_be_bytes());
            pkt.extend_from_slice(label);
            pkt.extend_from_slice(&[0, 0]);
            remaining -= 20;
        } else {
            let val_len = remaining - 4;
            pkt.extend_from_slice(&STUN_ATTR_SOFTWARE.to_be_bytes());
            pkt.extend_from_slice(&(val_len as u16).to_be_bytes());
            let prefix_len = label.len().min(val_len);
            pkt.extend_from_slice(&label[..prefix_len]);
            pkt.resize(pkt.len() + (val_len - prefix_len), b' ');
            remaining = 0;
        }
    }

    while remaining >= 4 {
        let chunk_total = remaining.min(MAX_PAD_CHUNK_TLV_BYTES);
        let val_len = chunk_total - 4;
        pkt.extend_from_slice(&STUN_ATTR_PADDING_OPT.to_be_bytes());
        pkt.extend_from_slice(&(val_len as u16).to_be_bytes());
        pkt.resize(pkt.len() + val_len, 0);
        remaining -= chunk_total;
    }

    pkt
}

pub(crate) fn parse_stun_binding_response(packet: &[u8], expected_tx_id: &[u8; 12]) -> Option<SocketAddr> {
    if packet.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([packet[0], packet[1]]);
    if msg_type != STUN_BINDING_SUCCESS {
        return None;
    }
    let msg_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    let cookie = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
    if cookie != STUN_MAGIC_COOKIE || &packet[8..20] != expected_tx_id {
        return None;
    }

    let body_end = (20 + msg_len).min(packet.len());
    let mut offset = 20usize;
    let mut fallback_mapped = None;

    while offset.checked_add(4).is_some_and(|hdr_end| hdr_end <= body_end) {
        let attr_type = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let attr_len = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]) as usize;
        offset += 4;
        let Some(val_end) = offset.checked_add(attr_len) else {
            break;
        };
        if val_end > body_end {
            break;
        }
        let val = &packet[offset..val_end];

        if attr_type == STUN_ATTR_XOR_MAPPED_ADDRESS {
            if let Some(addr) = decode_stun_xor_mapped(val, expected_tx_id) {
                return Some(addr);
            }
        } else if attr_type == STUN_ATTR_MAPPED_ADDRESS && fallback_mapped.is_none() {
            fallback_mapped = decode_stun_mapped(val);
        }

        // STUN attributes are padded to 4-byte boundaries.
        let padded = (attr_len + 3) & !3;
        offset = offset.saturating_add(padded);
    }

    fallback_mapped
}

fn decode_stun_xor_mapped(val: &[u8], tx_id: &[u8; 12]) -> Option<SocketAddr> {
    if val.len() < 4 {
        return None;
    }
    let family = val[1];
    let xport = u16::from_be_bytes([val[2], val[3]]) ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    let cookie_bytes = STUN_MAGIC_COOKIE.to_be_bytes();

    match family {
        0x01 if val.len() >= 8 => {
            let ip = Ipv4Addr::new(
                val[4] ^ cookie_bytes[0],
                val[5] ^ cookie_bytes[1],
                val[6] ^ cookie_bytes[2],
                val[7] ^ cookie_bytes[3],
            );
            Some(SocketAddr::new(IpAddr::V4(ip), xport))
        }
        0x02 if val.len() >= 20 => {
            let mut octets = [0u8; 16];
            for i in 0..4 {
                octets[i] = val[4 + i] ^ cookie_bytes[i];
            }
            for i in 0..12 {
                octets[4 + i] = val[8 + i] ^ tx_id[i];
            }
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), xport))
        }
        _ => None,
    }
}

fn decode_stun_mapped(val: &[u8]) -> Option<SocketAddr> {
    if val.len() < 4 {
        return None;
    }
    let family = val[1];
    let port = u16::from_be_bytes([val[2], val[3]]);

    match family {
        0x01 if val.len() >= 8 => Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(val[4], val[5], val[6], val[7])),
            port,
        )),
        0x02 if val.len() >= 20 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&val[4..20]);
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        _ => None,
    }
}
