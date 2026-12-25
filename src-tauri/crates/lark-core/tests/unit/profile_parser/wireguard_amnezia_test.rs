use std::io::Write;

use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use serde_json::json;

use crate::profile_parser::parse_import_input;

const AWG_31_CONF_FIXTURE: &str = r#"
[Interface]
PrivateKey = cHJpdmF0ZV9rZXlfZml4dHVyZV8wMDAwMDAwMDAwMDA=
Address = 10.66.66.2/32, fd42:42:42::2/128
DNS = 1.1.1.1, 8.8.8.8
MTU = 1380
Version = 3
Jc = 4
Jmin = 40
Jmax = 70
S1 = 30
S2 = 40
S3 = 12
S4 = 24
H1 = 100000-200000
H2 = 300000-400000
H3 = 500000-600000
H4 = 700000-800000
I1 = <b 0xc700000001><t><r 10>
I2 = <r 16>
HeaderProtectionKey = SGVhZGVyUHJvdGVjdGlvbktleUZpeHR1cmUxMjM0NTY=
RandomTrailers = 16-48
FutureCustomFlag = experimental

[Peer]
PublicKey = cHVibGljX2tleV9maXh0dXJlXzAwMDAwMDAwMDAwMDA=
PresharedKey = cHNrX2ZpeHR1cmVfMDAwMDAwMDAwMDAwMDAwMDAwMDA=
Endpoint = [2001:db8::42]:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
"#;

fn encode_amnezia_vpn_uri(payload: &str, padded: bool) -> String {
    let bytes = payload.as_bytes();
    let mut buf = Vec::new();
    buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    let mut encoder = ZlibEncoder::new(buf, Compression::default());
    encoder.write_all(bytes).unwrap();
    let compressed = encoder.finish().unwrap();
    let encoded = if padded {
        URL_SAFE.encode(compressed)
    } else {
        URL_SAFE_NO_PAD.encode(compressed)
    };
    format!("vpn://{encoded}")
}

#[test]
fn parses_awg_31_conf_with_ranges_cps_and_ipv6() {
    let profiles = parse_import_input(AWG_31_CONF_FIXTURE).unwrap();
    assert_eq!(profiles.len(), 1);
    let p = &profiles[0];

    assert_eq!(p.protocol, "wireguard");
    assert_eq!(p.server, "2001:db8::42");
    assert_eq!(p.port, 51820);
    assert!(p.supports_ipv6);
    assert_eq!(p.extra_fields["ip"], json!("10.66.66.2"));
    assert_eq!(p.extra_fields["ipv6"], json!("fd42:42:42::2"));
    assert_eq!(p.extra_fields["mtu"], json!(1380));
    assert_eq!(p.extra_fields["udp"], json!(true));
    assert_eq!(p.extra_fields["remote-dns-resolve"], json!(true));
    assert_eq!(p.extra_fields["persistent-keepalive"], json!(25));
    assert_eq!(p.extra_fields["dns"], json!(["1.1.1.1", "8.8.8.8"]));

    let awg = p.extra_fields["amnezia-wg-option"].as_object().unwrap();
    assert_eq!(awg["version"], json!(3));
    assert_eq!(awg["jc"], json!(4));
    assert_eq!(awg["jmin"], json!(40));
    assert_eq!(awg["jmax"], json!(70));
    assert_eq!(awg["s1"], json!(30));
    assert_eq!(awg["s4"], json!(24));
    assert_eq!(awg["h1"], json!("100000-200000"));
    assert_eq!(awg["h4"], json!("700000-800000"));
    assert_eq!(awg["i1"], json!("<b 0xc700000001><t><r 10>"));
    assert_eq!(awg["i2"], json!("<r 16>"));
    assert_eq!(
        awg["header-protection-key"],
        json!("SGVhZGVyUHJvdGVjdGlvbktleUZpeHR1cmUxMjM0NTY=")
    );
    assert_eq!(awg["random-trailers"], json!(true));
    assert_eq!(awg["future-custom-flag"], json!("experimental"));
}

#[test]
fn parses_wireguard_conf_without_forcing_mtu_1280_and_supports_awg_15_int_h() {
    let conf = r#"
[Interface]
PrivateKey = cHJpdmtleQ==
Address = 10.0.0.2/32
H1 = 111111
H2 = 222222
H3 = 333333
H4 = 444444

[Peer]
PublicKey = cHVia2V5
Endpoint = 198.51.100.10:51820
"#;
    let profiles = parse_import_input(conf).unwrap();
    let p = &profiles[0];
    assert!(!p.supports_ipv6);
    assert!(!p.extra_fields.contains_key("mtu"));
    let awg = p.extra_fields["amnezia-wg-option"].as_object().unwrap();
    assert_eq!(awg["h1"], json!(111111));
    assert_eq!(awg["h4"], json!(444444));
}

#[test]
fn parses_amnezia_vpn_uri_qcompress_nested_json_padded_and_unpadded() {
    let inner_last_config = json!({
        "config": AWG_31_CONF_FIXTURE,
        "hostName": "2001:db8::42",
        "port": 51820
    })
    .to_string();

    let container_json = json!({
        "description": "My AWG 3.1 Node",
        "containers": [
            {
                "container": "amnezia-awg",
                "awg": {
                    "last_config": inner_last_config
                }
            }
        ]
    })
    .to_string();

    for padded in [false, true] {
        let uri = encode_amnezia_vpn_uri(&container_json, padded);
        let profiles = parse_import_input(&uri).unwrap();
        assert_eq!(profiles.len(), 1);
        let p = &profiles[0];
        assert_eq!(p.name, "My AWG 3.1 Node");
        assert_eq!(p.protocol, "wireguard");
        assert_eq!(p.server, "2001:db8::42");
        assert_eq!(p.port, 51820);
        assert_eq!(p.source_format.as_deref(), Some("amnezia-vpn"));
        let awg = p.extra_fields["amnezia-wg-option"].as_object().unwrap();
        assert_eq!(awg["h1"], json!("100000-200000"));
        assert_eq!(awg["i1"], json!("<b 0xc700000001><t><r 10>"));
    }
}

#[test]
fn wireguard_conf_handles_inline_comments_gui_keys_multi_peer_and_dns_defaults() {
    let conf = r#"
[Interface] # primary client
PrivateKey = cHJpdmtleQ== ; inline comment
Address = 10.66.66.2/32 # client v4
DNS = corp.internal, 9.9.9.9 ; filter out search domain
Name = Work WG
Description = Corporate Tunnel
IncludedApplications = chrome.exe
ExcludedApplications = steam.exe
BlockUntunneledTraffic = true
NetShield = 1
ModerateNAT = true
I1 = <b 0xc700#001><r 16> # comment after CPS tag

[Peer] ; main gateway
PublicKey = Z2F0ZXdheV9wdWJrZXk=
PresharedKey = Z2F0ZXdheV9wc2s=
Endpoint = 198.51.100.10:51820 # endpoint comment

[Peer]
# Partial LAN peer without Endpoint must NOT overwrite gateway PublicKey
PublicKey = bGFuX3BlZXJfcHVia2V5
AllowedIPs = 10.66.66.3/32
"#;
    let p = &parse_import_input(conf).unwrap()[0];
    assert_eq!(p.server, "198.51.100.10");
    assert_eq!(p.port, 51820);
    assert_eq!(p.extra_fields["public-key"], json!("Z2F0ZXdheV9wdWJrZXk="));
    assert_eq!(p.extra_fields["pre-shared-key"], json!("Z2F0ZXdheV9wc2s="));
    assert_eq!(p.extra_fields["dns"], json!(["9.9.9.9"]));
    let awg = p.extra_fields["amnezia-wg-option"].as_object().unwrap();
    assert_eq!(awg.len(), 1, "GUI keys must not leak into amnezia-wg-option: {awg:?}");
    assert_eq!(awg["i1"], json!("<b 0xc700#001><r 16>"));

    // When no DNS IPs are specified and remote-dns-resolve is true, default to 1.1.1.1 / 1.0.0.1.
    let no_dns_conf = "[Interface]\nPrivateKey = cHJpdg==\nAddress = 10.0.0.2/32\nDNS = search.only.local\n[Peer]\nPublicKey = cHVi\nEndpoint = 198.51.100.1:51820\n";
    let p_nodns = &parse_import_input(no_dns_conf).unwrap()[0];
    assert_eq!(p_nodns.extra_fields["dns"], json!(["1.1.1.1", "1.0.0.1"]));

    // Missing Address must be rejected in both .conf and wireguard:// URI.
    let no_addr_conf = "[Interface]\nPrivateKey = cHJpdg==\n[Peer]\nPublicKey = cHVi\nEndpoint = 198.51.100.1:51820\n";
    assert!(parse_import_input(no_addr_conf).is_err());
    assert!(parse_import_input("wireguard://cHJpdg==@198.51.100.1:51820?publickey=cHVi#NoAddr").is_err());
}

#[test]
fn rejects_wireguard_mtu_zero() {
    let conf = "[Interface]\nPrivateKey = cHJpdg==\nAddress = 10.0.0.2/32\nMTU = 0\n[Peer]\nPublicKey = cHVi\nEndpoint = 198.51.100.1:51820\n";
    assert!(parse_import_input(conf).is_err());
    assert!(parse_import_input(
        "wireguard://cHJpdg==@198.51.100.1:51820?publickey=cHVi&address=10.0.0.2/32&mtu=0#ZeroMtu"
    )
    .is_err());
}
