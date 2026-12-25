use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::json;

use crate::profile_parser::{
    ensure_quoted_short_id_lines, parse_import_input, profile_to_yaml_snippet, update_profile_from_yaml,
};

#[test]
fn yaml_round_trip_preserves_unknown_fields_and_metadata_and_quotes_short_id() {
    let raw_yaml = r#"
name: Custom-Node
type: vless
server: 203.0.113.5
port: 443
uuid: 11111111-2222-3333-4444-555555555555
tls: true
ipv6: true
dialer-proxy: upstream-relay
future-mihomo-extension:
  nested-flag: true
  thresholds: [10, 20]
reality-opts:
  public-key: SomePubKey
  short-id: 01234567
  support-x25519mlkem768: true
"#;
    let mut initial = parse_import_input(raw_yaml).unwrap().pop().unwrap();
    initial.subscription_url = Some("https://sub.example.com/list".to_string());
    initial.latency_ms = Some(42);
    assert!(initial.supports_ipv6);
    assert_eq!(initial.extra_fields["reality-opts"]["short-id"], json!("01234567"));

    let snippet = profile_to_yaml_snippet(&initial).unwrap();
    assert!(
        snippet.contains("short-id: \"01234567\""),
        "expected quoted short-id, got:\n{snippet}"
    );

    let edited = snippet.replace("Custom-Node", "Renamed-Node");
    let updated = update_profile_from_yaml(&initial, &edited).unwrap();

    assert_eq!(updated.id, initial.id);
    assert_eq!(updated.subscription_url, initial.subscription_url);
    assert_eq!(updated.latency_ms, Some(42));
    assert_eq!(updated.name, "Renamed-Node");
    assert!(updated.supports_ipv6);
    assert_eq!(updated.extra_fields["dialer-proxy"], json!("upstream-relay"));
    assert_eq!(
        updated.extra_fields["future-mihomo-extension"]["nested-flag"],
        json!(true)
    );
    assert_eq!(updated.extra_fields["reality-opts"]["short-id"], json!("01234567"));
}

#[test]
fn parses_full_clash_config_with_proxies_key() {
    let full_yaml = r#"
mixed-port: 7890
proxies:
  - name: Node-A
    type: socks5
    server: 127.0.0.1
    port: 10820
  - name: Node-B
    type: wireguard
    server: 198.51.100.55
    port: 51820
    ip: 10.0.0.2
    ipv6: fd00::2
    private-key: priv
    public-key: pub
rules:
  - MATCH,DIRECT
"#;
    let profiles = parse_import_input(full_yaml).unwrap();
    assert_eq!(profiles.len(), 2);
    assert_eq!(profiles[0].name, "Node-A");
    assert!(!profiles[0].supports_ipv6);
    assert_eq!(profiles[1].name, "Node-B");
    assert!(profiles[1].supports_ipv6);
}

#[test]
fn quotes_tricky_hex_short_ids_without_numeric_coercion() {
    let yaml = "reality-opts:\n  short-id: 0e1234\n  short-id: 0x12\n  short-id: 01234567\n  short-id: '00a1b2'\n";
    let out = ensure_quoted_short_id_lines(yaml);
    assert!(out.contains("short-id: \"0e1234\""), "got:\n{out}");
    assert!(out.contains("short-id: \"0x12\""), "got:\n{out}");
    assert!(out.contains("short-id: \"01234567\""), "got:\n{out}");
    assert!(out.contains("short-id: \"00a1b2\""), "got:\n{out}");
}

#[test]
fn handles_utf8_fingerprint_and_mixed_subscription_headers() {
    // Multi-byte UTF-8 where byte index 7 is mid-character must never panic.
    let hy2 = "hy2://pass@hy2.example.org:443?pinSHA256=пароль123#UTF8-Pin";
    let p = &parse_import_input(hy2).unwrap()[0];
    assert_eq!(p.extra_fields["fingerprint"], json!("пароль123"));

    // Subscriptions starting with STATUS= / vmess:// must still parse supported URIs.
    let sub = [
        "STATUS=Remaining: 50GB",
        "vmess://eyJ2IjoiMiIsInBzIjoidm1lc3MifQ==",
        "vless://11111111-2222-3333-4444-555555555555@[2001:db8::9]:443?security=tls#IPv6-VLESS",
    ]
    .join("\n");
    let parsed = parse_import_input(&sub).unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].name, "IPv6-VLESS");
    assert!(
        parsed[0].supports_ipv6,
        "IPv6 literal server must default supports_ipv6 = true"
    );
}

#[test]
fn handles_userinfo_slashes_tuic_v4_token_ss_quirks_and_flow_yaml_quotes() {
    // Unencoded '/' in userinfo + Hysteria2 port hopping
    let hy2 = "hy2://ab/cd+ef=@hy2.example.org:443,20000-30000?sni=hy2.example.org#HY2-Slash";
    let p_hy2 = &parse_import_input(hy2).unwrap()[0];
    assert_eq!(p_hy2.extra_fields["password"], json!("ab/cd+ef="));
    assert_eq!(p_hy2.port, 443);
    assert_eq!(p_hy2.extra_fields["ports"], json!("443,20000-30000"));

    let trojan = "trojan://pa/ss@trojan.example.com:443#Trojan-Slash";
    assert_eq!(
        parse_import_input(trojan).unwrap()[0].extra_fields["password"],
        json!("pa/ss")
    );

    let socks = "socks5://us/er:pa/ss@[2001:db8::5]:1080#Socks-Slash";
    let p_socks = &parse_import_input(socks).unwrap()[0];
    assert_eq!(p_socks.extra_fields["username"], json!("us/er"));
    assert_eq!(p_socks.extra_fields["password"], json!("pa/ss"));
    assert!(p_socks.supports_ipv6);

    // TUIC v4 token (no password and non-UUID username) -> stored as "token", not "uuid"
    let tuic_v4 = "tuic://my-tuic/v4-token@tuic.example.com:443#TUIC-v4";
    let p_tuic = &parse_import_input(tuic_v4).unwrap()[0];
    assert_eq!(p_tuic.extra_fields["token"], json!("my-tuic/v4-token"));
    assert!(!p_tuic.extra_fields.contains_key("uuid"));

    // Legacy SS with percent-encoded base64 padding + plugin bools + udp=0 + ipv6=1
    let ss_legacy_b64 = STANDARD.encode("aes-256-gcm:sec@198.51.100.8:8388").replace('=', "%3D");
    let ss_uri = format!(
        "ss://{ss_legacy_b64}?udp=0&ipv6=1&plugin=v2ray-plugin%3Btls%3D1%3Bmux%3D0%3Bskip-cert-verify%3Dtrue%3Bv2ray-http-upgrade%3Dfalse#SS-Plugin"
    );
    let p_ss = &parse_import_input(&ss_uri).unwrap()[0];
    assert_eq!(p_ss.extra_fields["udp"], json!(false));
    assert!(p_ss.supports_ipv6);
    let plugin_opts = p_ss.extra_fields["plugin-opts"].as_object().unwrap();
    assert_eq!(plugin_opts["tls"], json!(true));
    assert_eq!(plugin_opts["mux"], json!(false));
    assert_eq!(plugin_opts["skip-cert-verify"], json!(true));
    assert_eq!(plugin_opts["v2ray-http-upgrade"], json!(false));

    // Empty SS password must be rejected
    let empty_pw = STANDARD.encode("aes-256-gcm:@198.51.100.8:8388");
    assert!(parse_import_input(&format!("ss://{empty_pw}#Bad")).is_err());

    // Flow YAML quotes & comments tracking + invalid server whitespace rejection
    let flow_yaml = "proxies:\n  - {name: \"Node, short-id: 0011\", type: vless, server: 198.51.100.9, port: 443, uuid: 11111111-2222-3333-4444-555555555555, reality-opts: {public-key: PK, short-id: 0099}} # short-id: 0123\n";
    let p_flow = &parse_import_input(flow_yaml).unwrap()[0];
    assert_eq!(p_flow.name, "Node, short-id: 0011");
    assert_eq!(p_flow.extra_fields["reality-opts"]["short-id"], json!("0099"));

    let bad_server_yaml = "name: Bad\ntype: socks5\nserver: \"bad host.example\"\nport: 1080\n";
    assert!(parse_import_input(bad_server_yaml).is_err());
}

#[test]
fn handles_wireguard_ipv6_endpoint_without_tunnel_v6_at_in_path_and_tuic_empty_password() {
    // WireGuard with outer IPv6 endpoint but IPv4-only inner client address must NOT claim supports_ipv6.
    let wg_v6_endpoint_v4_tunnel_conf = r#"
[Interface]
PrivateKey = cHJpdg==
Address = 10.66.66.2/32

[Peer]
PublicKey = cHVi
Endpoint = [2001:db8::42]:51820
"#;
    let p_wg_conf = &parse_import_input(wg_v6_endpoint_v4_tunnel_conf).unwrap()[0];
    assert_eq!(p_wg_conf.server, "2001:db8::42");
    assert!(!p_wg_conf.supports_ipv6);

    let wg_v6_endpoint_v4_tunnel_uri =
        "wireguard://cHJpdg==@[2001:db8::42]:51820?publickey=cHVi&address=10.66.66.2/32#WG-V4Tunnel";
    let p_wg_uri = &parse_import_input(wg_v6_endpoint_v4_tunnel_uri).unwrap()[0];
    assert_eq!(p_wg_uri.server, "2001:db8::42");
    assert!(!p_wg_uri.supports_ipv6);

    let wg_yaml_no_v6 = "name: WG-YAML\ntype: wireguard\nserver: 2001:db8::42\nport: 51820\nip: 10.0.0.2\nprivate-key: priv\npublic-key: pub\n";
    let p_wg_yaml = &parse_import_input(wg_yaml_no_v6).unwrap()[0];
    assert!(!p_wg_yaml.supports_ipv6);

    // String falsy values for `ipv6` in YAML must be treated as false even with an IPv6 literal server.
    for falsy in ["false", "FALSE", "0", "no", "No", "off", "OFF"] {
        let y = format!(
            "name: V6Off\ntype: vless\nserver: 2001:db8::9\nport: 443\nuuid: 11111111-2222-3333-4444-555555555555\nipv6: \"{falsy}\"\n"
        );
        let p = &parse_import_input(&y).unwrap()[0];
        assert!(!p.supports_ipv6, "expected ipv6=\"{falsy}\" to be false");
    }

    // `@` inside URL paths must NOT be treated as userinfo delimiter.
    let socks_at_path = "socks5://127.0.0.1:1080/@public#Socks-AtPath";
    let p_socks_path = &parse_import_input(socks_at_path).unwrap()[0];
    assert_eq!(p_socks_path.server, "127.0.0.1");
    assert_eq!(p_socks_path.port, 1080);
    assert!(!p_socks_path.extra_fields.contains_key("username"));
    assert!(!p_socks_path.extra_fields.contains_key("password"));

    let socks_bare_host_at_path = "socks5://proxy.example.com/@public#Socks-BareAtPath";
    let p_socks_bare = &parse_import_input(socks_bare_host_at_path).unwrap()[0];
    assert_eq!(p_socks_bare.server, "proxy.example.com");
    assert_eq!(p_socks_bare.port, 1080);
    assert!(!p_socks_bare.extra_fields.contains_key("username"));

    let hy2_at_path = "hy2://pw@hy2.example.org:443,20000-30000/@v1#HY2-AtPath";
    let p_hy2_path = &parse_import_input(hy2_at_path).unwrap()[0];
    assert_eq!(p_hy2_path.server, "hy2.example.org");
    assert_eq!(p_hy2_path.port, 443);
    assert_eq!(p_hy2_path.extra_fields["password"], json!("pw"));
    assert_eq!(p_hy2_path.extra_fields["ports"], json!("443,20000-30000"));

    let hy2_slash_and_at_path = "hy2://ab/cd+ef=@hy2.example.org:443,20000-30000/@v1#HY2-SlashAtPath";
    let p_hy2_both = &parse_import_input(hy2_slash_and_at_path).unwrap()[0];
    assert_eq!(p_hy2_both.server, "hy2.example.org");
    assert_eq!(p_hy2_both.port, 443);
    assert_eq!(p_hy2_both.extra_fields["password"], json!("ab/cd+ef="));
    assert_eq!(p_hy2_both.extra_fields["ports"], json!("443,20000-30000"));

    let socks_slash_and_at_path = "socks5://us/er:pa/ss@[2001:db8::5]:1080/@public#Socks-Both";
    let p_socks_both = &parse_import_input(socks_slash_and_at_path).unwrap()[0];
    assert_eq!(p_socks_both.server, "2001:db8::5");
    assert_eq!(p_socks_both.port, 1080);
    assert_eq!(p_socks_both.extra_fields["username"], json!("us/er"));
    assert_eq!(p_socks_both.extra_fields["password"], json!("pa/ss"));

    // TUIC v4 token with trailing `:` (empty password) must store `"token"`, not `"uuid"`.
    let tuic_empty_pass_token = "tuic://my-token:@tuic.example.com:443#TUIC-TokenColon";
    let p_tuic_tok = &parse_import_input(tuic_empty_pass_token).unwrap()[0];
    assert_eq!(p_tuic_tok.extra_fields["token"], json!("my-token"));
    assert!(!p_tuic_tok.extra_fields.contains_key("uuid"));
    assert!(!p_tuic_tok.extra_fields.contains_key("password"));

    let tuic_empty_pass_uuid = "tuic://11111111-1111-1111-1111-111111111111:@tuic.example.com:443#TUIC-UuidColon";
    let p_tuic_uuid = &parse_import_input(tuic_empty_pass_uuid).unwrap()[0];
    assert_eq!(
        p_tuic_uuid.extra_fields["uuid"],
        json!("11111111-1111-1111-1111-111111111111")
    );
    assert!(!p_tuic_uuid.extra_fields.contains_key("token"));
    assert!(!p_tuic_uuid.extra_fields.contains_key("password"));
}
