use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::sync::{Arc, Mutex, RwLock};

use crate::infra::mihomo::{
    generate_random_secret, parse_mihomo_version, pick_free_local_port, spawn_log_pump, MihomoVersion,
    RotatingLogWriter, MAX_LOG_LINE_BYTES, MAX_LOG_RING_LINES,
};

#[test]
fn parses_mihomo_version_outputs() {
    assert_eq!(
        parse_mihomo_version("Mihomo Meta v1.19.34 windows amd64 with go1.23.4"),
        MihomoVersion {
            version: "1.19.34".to_string(),
            meets_min_version: true,
        }
    );
    assert_eq!(
        parse_mihomo_version("Mihomo Meta v1.19.33 windows amd64"),
        MihomoVersion {
            version: "1.19.33".to_string(),
            meets_min_version: false,
        }
    );
    assert_eq!(
        parse_mihomo_version("Mihomo Meta v1.20.0-alpha windows amd64"),
        MihomoVersion {
            version: "1.20.0-alpha".to_string(),
            meets_min_version: true,
        }
    );
    assert_eq!(
        parse_mihomo_version("Mihomo Meta alpha-deadbeef windows amd64"),
        MihomoVersion {
            version: "alpha-deadbeef".to_string(),
            meets_min_version: false,
        }
    );
}

#[test]
fn generates_64_char_hex_secret_and_picks_free_port() {
    let s1 = generate_random_secret();
    let s2 = generate_random_secret();
    assert_eq!(s1.len(), 64);
    assert!(s1.chars().all(|c| c.is_ascii_hexdigit()));
    assert_ne!(s1, s2);

    let port = pick_free_local_port().expect("ephemeral port");
    assert!(port > 0);
    let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).expect("tcp free");
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).expect("udp free");
    drop((tcp, udp));
}

#[test]
fn log_pump_survives_non_utf8_caps_long_chunks_and_rotates() {
    let tmp_dir = std::env::temp_dir().join(format!(
        "lark-mihomo-log-test-{}-{}",
        std::process::id(),
        &generate_random_secret()[..12]
    ));
    fs::create_dir_all(&tmp_dir).expect("create temp dir");
    let log_path = tmp_dir.join("mihomo.log");
    let rotated_path = tmp_dir.join("mihomo.log.1");

    let file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&log_path)
        .expect("open log");
    let writer = Arc::new(Mutex::new(RotatingLogWriter::new(log_path.clone(), file, 200)));
    let ring = Arc::new(RwLock::new(VecDeque::with_capacity(MAX_LOG_RING_LINES)));

    let mut payload: Vec<u8> = Vec::new();
    payload.extend_from_slice(b"first-valid-line\n");
    payload.extend_from_slice(&[b'b', b'a', b'd', b':', 0xFF, 0xFE, b'!', b'\n']);
    payload.extend_from_slice(&vec![b'X'; MAX_LOG_LINE_BYTES + 128]);
    payload.push(b'\n');
    payload.extend_from_slice(b"after-non-utf8-and-rotation\n");

    let handle = spawn_log_pump(
        "mihomo-test-pump",
        std::io::Cursor::new(payload),
        Some("[stderr] "),
        Arc::clone(&ring),
        Arc::clone(&writer),
    )
    .expect("spawn pump");
    handle.join().expect("join pump");

    let lines: Vec<String> = ring.read().unwrap().iter().cloned().collect();
    assert_eq!(lines.len(), 5);
    assert_eq!(lines[0], "[stderr] first-valid-line");
    assert!(lines[1].starts_with("[stderr] bad:"));
    assert_eq!(lines[4], "[stderr] after-non-utf8-and-rotation");

    assert!(rotated_path.is_file(), "expected rotated mihomo.log.1");
    let current_contents = fs::read_to_string(&log_path).expect("read current log");
    assert!(current_contents.contains("after-non-utf8-and-rotation"));

    drop(writer);
    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn rotate_resets_counter_and_preserves_rotated_log_when_active_file_missing() {
    let tmp_dir = std::env::temp_dir().join(format!(
        "lark-mihomo-rotate-guard-{}-{}",
        std::process::id(),
        &generate_random_secret()[..12]
    ));
    fs::create_dir_all(&tmp_dir).expect("create temp dir");
    let log_path = tmp_dir.join("mihomo.log");
    let rotated_path = tmp_dir.join("mihomo.log.1");

    let file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&log_path)
        .expect("open log");
    let mut writer = RotatingLogWriter::new(log_path.clone(), file, 16);

    writer.writer = None;
    writer.written_bytes = 64;
    fs::remove_file(&log_path).expect("remove active log");
    fs::write(&rotated_path, b"precious-previous-log\n").expect("write rotated log");

    writer.path = tmp_dir.join("missing-subdir").join("mihomo.log");
    writer.rotate();
    assert!(writer.writer.is_none());
    assert_eq!(writer.written_bytes, 0);
    writer.write_line("line-while-reopen-failed", true);
    assert_eq!(
        fs::read_to_string(&rotated_path).expect("rotated log preserved"),
        "precious-previous-log\n"
    );

    drop(writer);
    let _ = fs::remove_dir_all(&tmp_dir);
}
