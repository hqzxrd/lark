use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::json;

use crate::profile_parser::{parse_import_input, profile_to_yaml_snippet};

#[test]
fn parses_vless_reality_with_leading_zero_short_id_and_pq_default() {
    let uri = "vless://11111111-2222-3333-4444-555555555555@198.51.100.7:443?security=reality&sni=www.example.com&pbk=PublicKeyValue123&sid=00a1b2&flow=xtls-rprx-vision&type=tcp#Reality-Node";
    let profiles = parse_import_input(uri).unwrap();
    assert_eq!(profiles.len(), 1);
    let p = &profiles[0];

    assert_eq!(p.name, "Reality-Node");
    assert_eq!(p.protocol, "vless");
    assert_eq!(p.server, "198.51.100.7");
    assert_eq!(p.port, 443);
    assert_eq!(p.extra_fields["tls"], json!(true));
    assert_eq!(p.extra_fields["udp"], json!(true));
    assert_eq!(p.extra_fields["servername"], json!("www.example.com"));
    assert_eq!(p.extra_fields["flow"], json!("xtls-rprx-vision"));
    assert_eq!(p.extra_fields["client-fingerprint"], json!("chrome"));

    let reality = p.extra_fields["reality-opts"].as_object().unwrap();
    assert_eq!(reality["public-key"], json!("PublicKeyValue123"));
    assert_eq!(reality["short-id"], json!("00a1b2"));
    assert_eq!(reality["support-x25519mlkem768"], json!(true));

    let snippet = profile_to_yaml_snippet(p).unwrap();
    assert!(
        snippet.contains("short-id: \"00a1b2\""),
        "expected quoted short-id in YAML snippet, got:\n{snippet}"
    );
}

#[test]
fn parses_vless_xhttp_with_url_encoded_json_extra() {
    let uri = "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@cdn.example.net:443?security=tls&sni=cdn.example.net&type=xhttp&path=%2Fedge%2Fsplit&host=cdn.example.net&mode=auto&alpn=h2,http/1.1&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%2C%22noGRPCHeader%22%3Atrue%2C%22xmux%22%3A%7B%22maxConcurrency%22%3A%2216-32%22%7D%7D#CDN-XHTTP";
    let profiles = parse_import_input(uri).unwrap();
    let p = &profiles[0];

    assert_eq!(p.protocol, "vless");
    assert_eq!(p.extra_fields["network"], json!("xhttp"));
    assert_eq!(p.extra_fields["tls"], json!(true));
    assert_eq!(p.extra_fields["alpn"], json!(["h2", "http/1.1"]));

    let xhttp = p.extra_fields["xhttp-opts"].as_object().unwrap();
    assert_eq!(xhttp["path"], json!("/edge/split"));
    assert_eq!(xhttp["host"], json!("cdn.example.net"));
    assert_eq!(xhttp["mode"], json!("auto"));
    assert_eq!(xhttp["x-padding-bytes"], json!("100-1000"));
    assert_eq!(xhttp["no-grpc-header"], json!(true));
    assert_eq!(xhttp["reuse-settings"]["max-concurrency"], json!("16-32"));
}

#[test]
fn parses_flow_yaml_short_id_and_hysteria2_port_hopping_and_zero_bandwidth() {
    let flow_yaml = "proxies:\n  - {name: FlowReality, type: vless, server: 198.51.100.9, port: 443, uuid: 11111111-2222-3333-4444-555555555555, tls: true, reality-opts: {public-key: PubKey123, short-id: 01234567}}\n";
    let profiles = parse_import_input(flow_yaml).unwrap();
    assert_eq!(profiles.len(), 1);
    assert_eq!(profiles[0].extra_fields["reality-opts"]["short-id"], json!("01234567"));

    let hy2_hop = "hy2://pass@hy2.example.org:443,20000-30000?upmbps=0&downmbps=0#HY2-Hop";
    let hy2 = parse_import_input(hy2_hop).unwrap();
    assert_eq!(hy2[0].port, 443);
    assert_eq!(hy2[0].extra_fields["ports"], json!("443,20000-30000"));
    assert!(!hy2[0].extra_fields.contains_key("up"));
    assert!(!hy2[0].extra_fields.contains_key("down"));
}

#[test]
fn parses_hysteria2_with_pin_and_salamander_without_up_down() {
    let pin_hex = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    let uri = format!(
        "hysteria2://my-secret-pass@hy2.example.org:8443?sni=hy2.example.org&obfs=salamander&obfs-password=obfs-key&pinSHA256=sha256/{pin_hex}&insecure=1&alpn=h3&mport=20000-30000#HY2-Fast"
    );
    let profiles = parse_import_input(&uri).unwrap();
    let p = &profiles[0];

    assert_eq!(p.name, "HY2-Fast");
    assert_eq!(p.protocol, "hysteria2");
    assert_eq!(p.server, "hy2.example.org");
    assert_eq!(p.port, 8443);
    assert_eq!(p.extra_fields["password"], json!("my-secret-pass"));
    assert_eq!(p.extra_fields["sni"], json!("hy2.example.org"));
    assert_eq!(p.extra_fields["obfs"], json!("salamander"));
    assert_eq!(p.extra_fields["obfs-password"], json!("obfs-key"));
    assert_eq!(p.extra_fields["fingerprint"], json!(pin_hex));
    assert_eq!(p.extra_fields["skip-cert-verify"], json!(true));
    assert_eq!(p.extra_fields["ports"], json!("20000-30000"));
    assert_eq!(p.extra_fields["alpn"], json!(["h3"]));
    assert!(
        !p.extra_fields.contains_key("up"),
        "Hysteria2 must omit 'up' for BBR when absent in URI"
    );
    assert!(
        !p.extra_fields.contains_key("down"),
        "Hysteria2 must omit 'down' for BBR when absent in URI"
    );

    // Also verify RFC 7469 base64 32-byte sha256/ pin converts to 64-char hex.
    let b64_pin = STANDARD.encode([0xABu8; 32]);
    let uri_b64 = format!("hy2://pw@hy2.example.org:443?pinSHA256=sha256/{b64_pin}#HY2-B64");
    let p_b64 = &parse_import_input(&uri_b64).unwrap()[0];
    assert_eq!(p_b64.extra_fields["fingerprint"], json!("ab".repeat(32)));
}

#[test]
fn parses_hysteria2_explicit_bandwidth_when_present() {
    let uri = "hy2://pass@hy2.example.org:443?upmbps=50&downmbps=200#HY2-Brutal";
    let profiles = parse_import_input(uri).unwrap();
    let p = &profiles[0];
    assert_eq!(p.extra_fields["up"], json!("50 Mbps"));
    assert_eq!(p.extra_fields["down"], json!("200 Mbps"));
}

#[test]
fn parses_trojan_tuic_ss_socks5_and_wireguard_uris() {
    let trojan = "trojan://secret123@trojan.example.com:443?sni=trojan.example.com&type=grpc&serviceName=mygrpc#Trojan";
    let p_trojan = &parse_import_input(trojan).unwrap()[0];
    assert_eq!(p_trojan.protocol, "trojan");
    assert_eq!(p_trojan.extra_fields["network"], json!("grpc"));
    assert_eq!(p_trojan.extra_fields["grpc-opts"]["grpc-service-name"], json!("mygrpc"));

    let tuic = "tuic://11111111-1111-1111-1111-111111111111:tuicpass@tuic.example.com:443?congestion_control=bbr&alpn=h3&udp_relay_mode=native&reduce_rtt=1#TUIC";
    let p_tuic = &parse_import_input(tuic).unwrap()[0];
    assert_eq!(p_tuic.protocol, "tuic");
    assert_eq!(p_tuic.extra_fields["congestion-control"], json!("bbr"));
    assert_eq!(p_tuic.extra_fields["udp-relay-mode"], json!("native"));
    assert_eq!(p_tuic.extra_fields["reduce-rtt"], json!(true));

    // SIP002 Shadowsocks
    let sip002_user = STANDARD.encode("aes-256-gcm:my-ss-pass");
    let ss_sip002 = format!("ss://{sip002_user}@198.51.100.2:8388#SS-SIP002");
    let p_ss1 = &parse_import_input(&ss_sip002).unwrap()[0];
    assert_eq!(p_ss1.protocol, "ss");
    assert_eq!(p_ss1.extra_fields["cipher"], json!("aes-256-gcm"));
    assert_eq!(p_ss1.extra_fields["password"], json!("my-ss-pass"));

    // Legacy full-base64 Shadowsocks
    let legacy_body = STANDARD.encode("chacha20-ietf-poly1305:legacy-pass@198.51.100.3:9000");
    let ss_legacy = format!("ss://{legacy_body}#SS-Legacy");
    let p_ss2 = &parse_import_input(&ss_legacy).unwrap()[0];
    assert_eq!(p_ss2.protocol, "ss");
    assert_eq!(p_ss2.server, "198.51.100.3");
    assert_eq!(p_ss2.port, 9000);
    assert_eq!(p_ss2.extra_fields["cipher"], json!("chacha20-ietf-poly1305"));

    // SOCKS5
    let socks = "socks5://alice:bob@127.0.0.1:10820?udp=true#LocalXray";
    let p_socks = &parse_import_input(socks).unwrap()[0];
    assert_eq!(p_socks.protocol, "socks5");
    assert_eq!(p_socks.extra_fields["username"], json!("alice"));
    assert_eq!(p_socks.extra_fields["password"], json!("bob"));

    // WireGuard URI with unencoded slash in base64 private key
    let wg = "wireguard://abc/def+123=@198.51.100.9:51820?publickey=pub+key/456=&address=10.8.0.2/32,fd00::2/128&mtu=1400#WG-URI";
    let p_wg = &parse_import_input(wg).unwrap()[0];
    assert_eq!(p_wg.protocol, "wireguard");
    assert!(p_wg.supports_ipv6);
    assert_eq!(p_wg.extra_fields["private-key"], json!("abc/def+123="));
    assert_eq!(p_wg.extra_fields["public-key"], json!("pub+key/456="));
    assert_eq!(p_wg.extra_fields["ip"], json!("10.8.0.2"));
    assert_eq!(p_wg.extra_fields["ipv6"], json!("fd00::2"));
    assert_eq!(p_wg.extra_fields["mtu"], json!(1400));
}

#[test]
fn parses_base64_subscription_payload_with_multiple_uris() {
    let lines = [
        "vless://11111111-2222-3333-4444-555555555555@198.51.100.1:443?security=reality&pbk=PK1&sid=01234567#Sub-1",
        "hy2://pw@198.51.100.2:443?sni=example.com#Sub-2",
    ]
    .join("\n");
    let encoded = STANDARD.encode(lines);

    let profiles = parse_import_input(&encoded).unwrap();
    assert_eq!(profiles.len(), 2);
    assert_eq!(profiles[0].name, "Sub-1");
    assert_eq!(profiles[0].extra_fields["reality-opts"]["short-id"], json!("01234567"));
    assert_eq!(profiles[1].name, "Sub-2");
    assert_eq!(profiles[1].protocol, "hysteria2");
}

#[test]
fn rejects_explicit_port_zero_in_uris() {
    assert!(
        parse_import_input("vless://11111111-2222-3333-4444-555555555555@198.51.100.1:0?security=tls#ZeroPort")
            .is_err()
    );
    assert!(parse_import_input("hy2://pw@hy2.example.org:0#ZeroPort").is_err());
    assert!(parse_import_input("trojan://pw@trojan.example.org:0#ZeroPort").is_err());
    assert!(parse_import_input("socks5://127.0.0.1:0#ZeroPort").is_err());
    assert!(
        parse_import_input("wireguard://cHJpdg==@198.51.100.1:0?publickey=cHVi&address=10.0.0.2/32#ZeroPort").is_err()
    );
}
