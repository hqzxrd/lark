use lark_ipc::{
    decode_message, encode_message, extract_exe_from_command_line, is_valid_test_pipe_name, NrptScope,
    ServiceHealthPayload, ServiceRequest, ServiceResponse,
};

#[test]
fn round_trips_service_request_and_response_with_newline_framing() {
    let req = ServiceRequest::HealthCheck {
        proxifyre_exe_path: Some(r"C:\Program Files\ProxiFyre\ProxiFyre.exe".to_string()),
    };
    let encoded = encode_message(&req).expect("encode request");
    assert_eq!(encoded.last(), Some(&b'\n'));
    let decoded: ServiceRequest = decode_message(&encoded[..encoded.len() - 1]).expect("decode");
    assert!(matches!(
        decoded,
        ServiceRequest::HealthCheck {
            proxifyre_exe_path: Some(_)
        }
    ));

    let resp = ServiceResponse::Health(ServiceHealthPayload {
        service_version: "0.1.4".to_string(),
        proxifyre_installed: true,
        ..Default::default()
    });
    let encoded_resp = encode_message(&resp).expect("encode response");
    let decoded_resp: ServiceResponse =
        decode_message(&encoded_resp[..encoded_resp.len() - 1]).expect("decode response");
    assert!(matches!(decoded_resp, ServiceResponse::Health(_)));
}

#[test]
fn decodes_legacy_payloads_missing_defaulted_fields() {
    let legacy_ks = r#"{"op":"setKillSwitchState","blockActive":true,"targets":[],"blockInboundInterfaces":[]}"#;
    let decoded: ServiceRequest = decode_message(legacy_ks.as_bytes()).expect("legacy ks");
    match decoded {
        ServiceRequest::SetKillSwitchState(ks) => {
            assert!(ks.transient_targets.is_empty());
            assert!(ks.blocked_loopback_ports.is_empty());
        }
        other => panic!("unexpected variant: {other:?}"),
    }

    let legacy_nrpt =
        r#"{"op":"setNrptPolicy","enabled":false,"rules":[],"dirtyStatePath":"C:\\runtime\\dirty-state.json"}"#;
    let decoded: ServiceRequest = decode_message(legacy_nrpt.as_bytes()).expect("legacy nrpt");
    match decoded {
        ServiceRequest::SetNrptPolicy(nrpt) => assert_eq!(nrpt.scope, NrptScope::Module),
        other => panic!("unexpected variant: {other:?}"),
    }
}

#[test]
fn validates_nrpt_scope_enum_serialization() {
    let module_json = r#"{"op":"setNrptPolicy","enabled":false,"rules":[],"dirtyStatePath":"C:\\runtime\\dirty-state.json","scope":"module"}"#;
    let module_req = decode_message::<ServiceRequest>(module_json.as_bytes()).expect("module scope");
    match &module_req {
        ServiceRequest::SetNrptPolicy(req) => assert_eq!(req.scope, NrptScope::Module),
        other => panic!("unexpected variant: {other:?}"),
    }
    let module_encoded = encode_message(&module_req).expect("encode module scope");
    assert!(std::str::from_utf8(&module_encoded)
        .expect("utf8")
        .contains(r#""scope":"module""#));

    let pdns_json = r#"{"op":"setNrptPolicy","enabled":false,"rules":[],"dirtyStatePath":"C:\\runtime\\dirty-state.json","scope":"protectedDns"}"#;
    let pdns_req = decode_message::<ServiceRequest>(pdns_json.as_bytes()).expect("protectedDns scope");
    match &pdns_req {
        ServiceRequest::SetNrptPolicy(req) => assert_eq!(req.scope, NrptScope::ProtectedDns),
        other => panic!("unexpected variant: {other:?}"),
    }
    let pdns_encoded = encode_message(&pdns_req).expect("encode protectedDns scope");
    assert!(std::str::from_utf8(&pdns_encoded)
        .expect("utf8")
        .contains(r#""scope":"protectedDns""#));

    let invalid_json = r#"{"op":"setNrptPolicy","enabled":false,"rules":[],"dirtyStatePath":"C:\\runtime\\dirty-state.json","scope":"unknown"}"#;
    assert!(decode_message::<ServiceRequest>(invalid_json.as_bytes()).is_err());
}

#[test]
fn validates_test_pipe_names_strictly() {
    assert!(is_valid_test_pipe_name(r"\\.\pipe\lark-test-run_01"));
    assert!(!is_valid_test_pipe_name(r"\\.\pipe\lark-privileged-v1"));
    assert!(!is_valid_test_pipe_name(r"\\.\pipe\lark-test-"));
    assert!(!is_valid_test_pipe_name(r"\\.\pipe\lark-test-bad name"));
    assert!(!is_valid_test_pipe_name(r"\\.\pipe\lark-test-a\b"));
}

#[test]
fn extracts_executable_paths_from_service_command_lines() {
    assert_eq!(
        extract_exe_from_command_line(r#""C:\Program Files\ProxiFyre\ProxiFyre.exe" --flag"#),
        Some(r"C:\Program Files\ProxiFyre\ProxiFyre.exe".to_string())
    );
    assert_eq!(
        extract_exe_from_command_line(r"C:\Program Files\ProxiFyre\ProxiFyre.exe --run"),
        Some(r"C:\Program Files\ProxiFyre\ProxiFyre.exe".to_string())
    );
    assert_eq!(extract_exe_from_command_line("   "), None);
}
