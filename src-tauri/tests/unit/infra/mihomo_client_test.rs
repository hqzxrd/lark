use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::infra::mihomo::{
    enrich_connection, MihomoClient, MihomoConnectionMetadata, MihomoConnectionsPayloadForTest, MihomoRawConnection,
};
use lark_core::error::AppError;
use lark_core::models::{AppRule, AppTarget};

#[derive(Debug, Clone)]
struct RecordedRequest {
    request_line: String,
    authorization: Option<String>,
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> RecordedRequest {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 512];
    loop {
        let n = stream.read(&mut chunk).await.expect("read request");
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= 16 * 1024 {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines = text.split("\r\n");
    let request_line = lines.next().unwrap_or_default().to_string();
    let authorization = lines.find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("authorization")
            .then(|| value.trim().to_string())
    });
    RecordedRequest {
        request_line,
        authorization,
    }
}

async fn write_http_response(stream: &mut tokio::net::TcpStream, status: &str, content_type: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await.expect("write response");
    let _ = stream.shutdown().await;
}

async fn spawn_one_shot_server(
    status: &'static str,
    content_type: &'static str,
    body: &'static str,
) -> (u16, tokio::task::JoinHandle<RecordedRequest>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock server");
    let port = listener.local_addr().expect("local addr").port();
    let handle = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let req = read_http_request(&mut stream).await;
        write_http_response(&mut stream, status, content_type, body).await;
        req
    });
    (port, handle)
}

async fn allocate_closed_loopback_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind temp port");
    let port = listener.local_addr().expect("local addr").port();
    drop(listener);
    port
}

#[test]
fn enrich_connection_resolves_app_tag_and_sniff_host() {
    let rules = vec![AppRule {
        id: "discord".into(),
        display_name: "Discord".to_string(),
        target: AppTarget::ExactPath {
            path: r"C:\Apps\Discord\Discord.exe".to_string(),
        },
        enabled: true,
        kill_switch: false,
        kill_switch_persistent: false,
        tcp_only: false,
        pinned: true,
        icon_data_url: Some("data:image/png;base64,AAA".to_string()),
    }];

    let raw = MihomoRawConnection {
        id: "conn-1".to_string(),
        metadata: MihomoConnectionMetadata {
            network: "tcp".to_string(),
            host: String::new(),
            sniff_host: "gateway.discord.gg".to_string(),
            destination_ip: "162.159.135.234".to_string(),
            destination_port: "443".to_string(),
            process: "ProxiFyre.exe".to_string(),
            process_path: r"C:\Program Files\ProxiFyre\ProxiFyre.exe".to_string(),
            inbound_name: "vpn-standard".to_string(),
            inbound_user: "app:discord".to_string(),
        },
        upload: 512,
        download: 2048,
        start: "2026-12-24T10:00:00Z".to_string(),
        chains: vec!["PROXY".to_string()],
        rule: "MATCH".to_string(),
        rule_payload: String::new(),
    };

    let enriched = enrich_connection(&raw, &rules);
    assert_eq!(enriched.app_id.as_ref().map(|id| id.as_str()), Some("discord"));
    assert_eq!(enriched.app_name, "Discord");
    assert_eq!(enriched.app_icon.as_deref(), Some("data:image/png;base64,AAA"));
    assert_eq!(enriched.source_process, "ProxiFyre.exe");
    assert_eq!(enriched.host, "gateway.discord.gg");
    assert_eq!(enriched.sniff_host.as_deref(), Some("gateway.discord.gg"));
}

#[test]
fn enrich_connection_falls_back_to_process_when_untagged() {
    let raw = MihomoRawConnection {
        id: "conn-2".to_string(),
        metadata: MihomoConnectionMetadata {
            network: "udp".to_string(),
            host: "vk.ru".to_string(),
            sniff_host: String::new(),
            destination_ip: "87.240.132.72".to_string(),
            destination_port: "443".to_string(),
            process: "chrome.exe".to_string(),
            process_path: String::new(),
            inbound_name: "vpn-standard".to_string(),
            inbound_user: String::new(),
        },
        upload: 10,
        download: 20,
        start: "2026-12-24T10:00:00Z".to_string(),
        chains: vec!["DIRECT".to_string()],
        rule: "DOMAIN-SUFFIX".to_string(),
        rule_payload: "ru".to_string(),
    };

    let enriched = enrich_connection(&raw, &[]);
    assert!(enriched.app_id.is_none());
    assert_eq!(enriched.app_name, "chrome.exe");
    assert!(enriched.app_icon.is_none());
    assert_eq!(enriched.rule, "DOMAIN-SUFFIX,ru");
}

#[test]
fn handles_null_connections_array_in_mihomo_json() {
    let payload: MihomoConnectionsPayloadForTest =
        serde_json::from_str(r#"{"downloadTotal":100,"uploadTotal":50,"connections":null}"#)
            .expect("decode null connections");
    assert_eq!(payload.download_total, 100);
    assert_eq!(payload.upload_total, 50);
    assert!(payload.connections.is_empty());
}

#[test]
fn encodes_proxy_delay_and_ws_urls_safely_for_unicode_slashes_and_dot_segments() {
    let client = MihomoClient::new(19090, "tok+en/1=2&3%".to_string()).expect("client");

    let ws = client.build_ws_url("traffic");
    assert_eq!(ws, "ws://127.0.0.1:19090/traffic?token=tok%2Ben%2F1%3D2%263%25");

    let delay_url = client
        .build_proxy_delay_url("Москва / RU #1 100% 🚀", "https://www.gstatic.com/generate_204", 5000)
        .expect("delay url");
    assert_eq!(
        delay_url.path(),
        "/proxies/%D0%9C%D0%BE%D1%81%D0%BA%D0%B2%D0%B0%20%2F%20RU%20%231%20100%25%20%F0%9F%9A%80/delay"
    );

    let percent_url = client
        .build_proxy_delay_url("node%20name", "https://www.gstatic.com/generate_204", 5000)
        .expect("percent url");
    assert_eq!(percent_url.path(), "/proxies/node%2520name/delay");

    assert!(client
        .build_proxy_delay_url("..", "https://www.gstatic.com/generate_204", 5000)
        .is_err());
    assert!(client.build_close_connection_url(".").is_err());
    assert!(client.build_close_connection_url("..").is_err());

    let close_url = client.build_close_connection_url("../evil").expect("close url");
    assert_eq!(close_url.path(), "/connections/%2E%2E%2Fevil");
}

#[tokio::test]
async fn get_version_sends_bearer_secret_and_parses_json() {
    let (port, server) = spawn_one_shot_server("200 OK", "application/json", r#"{"version":"v1.19.36"}"#).await;
    let client = MihomoClient::new(port, "test-secret-123".to_string()).expect("client");

    let version = client.get_version().await.expect("version");
    let req = server.await.expect("server task");

    assert_eq!(version, "v1.19.36");
    assert_eq!(req.request_line, "GET /version HTTP/1.1");
    assert_eq!(req.authorization.as_deref(), Some("Bearer test-secret-123"));
}

#[tokio::test]
async fn get_version_omits_authorization_header_when_secret_is_empty() {
    let (port, server) = spawn_one_shot_server("200 OK", "application/json", r#"{"version":"v1.19.36"}"#).await;
    let client = MihomoClient::new(port, String::new()).expect("client");

    let version = client.get_version().await.expect("version");
    let req = server.await.expect("server task");

    assert_eq!(version, "v1.19.36");
    assert!(req.authorization.is_none());
}

#[tokio::test]
async fn get_version_rejects_401_500_and_invalid_json() {
    for (status, body) in [
        ("401 Unauthorized", r#"{"message":"Unauthorized"}"#),
        ("500 Internal Server Error", "boom"),
        ("200 OK", "{not-json"),
    ] {
        let (port, server) = spawn_one_shot_server(status, "application/json", body).await;
        let client = MihomoClient::new(port, "secret".to_string()).expect("client");
        let err = client.get_version().await.expect_err("expected error");
        assert!(
            matches!(err, AppError::Mihomo(_)),
            "expected AppError::Mihomo for {status}/{body}, got {err:?}"
        );
        let _ = server.await;
    }
}

#[tokio::test]
async fn test_proxy_delay_returns_delay_on_200_and_verifies_auth_and_query() {
    let (port, server) = spawn_one_shot_server("200 OK", "application/json", r#"{"delay":42}"#).await;
    let client = MihomoClient::new(port, "delay-secret".to_string()).expect("client");

    let delay = client
        .test_proxy_delay("PROXY", "https://example.com/generate_204", 1500)
        .await
        .expect("delay result");
    let req = server.await.expect("server task");

    assert_eq!(delay, Some(42));
    assert_eq!(req.authorization.as_deref(), Some("Bearer delay-secret"));
    assert!(req
        .request_line
        .starts_with("GET /proxies/PROXY/delay?timeout=1500&url="));
    assert!(req.request_line.contains("example.com"));
}

#[tokio::test]
async fn test_proxy_delay_maps_http_statuses_accurately() {
    let (port_404, srv_404) = spawn_one_shot_server("404 Not Found", "application/json", r#"{"message":"nope"}"#).await;
    let client_404 = MihomoClient::new(port_404, "s".to_string()).expect("client");
    let err_404 = client_404
        .test_proxy_delay("MISSING", "https://example.com/generate_204", 500)
        .await
        .expect_err("404 must fail");
    assert!(matches!(err_404, AppError::NotFound(_)));
    let _ = srv_404.await;

    let (port_401, srv_401) =
        spawn_one_shot_server("401 Unauthorized", "application/json", r#"{"message":"unauthorized"}"#).await;
    let client_401 = MihomoClient::new(port_401, "s".to_string()).expect("client");
    let err_401 = client_401
        .test_proxy_delay("PROXY", "https://example.com/generate_204", 500)
        .await
        .expect_err("401 must fail");
    assert!(matches!(err_401, AppError::Mihomo(_)));
    let _ = srv_401.await;

    let (port_403, srv_403) = spawn_one_shot_server("403 Forbidden", "text/plain", "forbidden").await;
    let client_403 = MihomoClient::new(port_403, "s".to_string()).expect("client");
    let err_403 = client_403
        .test_proxy_delay("PROXY", "https://example.com/generate_204", 500)
        .await
        .expect_err("403 must fail");
    assert!(matches!(err_403, AppError::Mihomo(_)));
    let _ = srv_403.await;

    // 408 / 500 / 502 / 503 / 504 indicate proxy timeout or upstream failure and map to Ok(None).
    for status in [
        "408 Request Timeout",
        "500 Internal Server Error",
        "502 Bad Gateway",
        "503 Service Unavailable",
        "504 Gateway Timeout",
    ] {
        let (port, srv) = spawn_one_shot_server(status, "application/json", "{}").await;
        let client = MihomoClient::new(port, "s".to_string()).expect("client");
        let res = client
            .test_proxy_delay("PROXY", "https://example.com/generate_204", 500)
            .await
            .expect("upstream failure maps to Ok(None)");
        assert_eq!(res, None, "expected Ok(None) for HTTP {status}");
        let _ = srv.await;
    }
}

#[tokio::test]
async fn test_proxy_delay_returns_none_on_request_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind stalling server");
    let port = listener.local_addr().expect("local addr").port();
    let server = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let _ = read_http_request(&mut stream).await;
            // Exceed DELAY_PROBE_TIMEOUT_SLACK_MS (3000ms) + timeout_ms (10ms).
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
    });

    let client = MihomoClient::new(port, "s".to_string()).expect("client");
    let res = client
        .test_proxy_delay("SLOW", "https://example.com/generate_204", 10)
        .await
        .expect("timeout should map to Ok(None)");
    server.abort();
    assert_eq!(res, None);
}

#[tokio::test]
async fn wait_ready_with_check_aborts_immediately_when_process_exits() {
    let port = allocate_closed_loopback_port().await;
    let client = MihomoClient::new(port, "s".to_string()).expect("client");
    let checks = Arc::new(AtomicUsize::new(0));
    let checks_clone = Arc::clone(&checks);

    let started = Instant::now();
    let err = client
        .wait_ready_with_check(Duration::from_secs(5), move || {
            checks_clone.fetch_add(1, Ordering::SeqCst);
            false
        })
        .await
        .expect_err("must abort immediately when is_alive returns false");

    assert!(matches!(err, AppError::Mihomo(_)));
    assert_eq!(checks.load(Ordering::SeqCst), 1);
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "aborted too slowly: {:?}",
        started.elapsed()
    );
}
