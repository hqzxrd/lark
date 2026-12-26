use std::path::PathBuf;

use serde_json::Map;
use uuid::Uuid;

use crate::infra::interceptor::InterceptorState;
use crate::infra::storage::PortableStorage;
use crate::modules::ModuleHooksSnapshot;
use crate::services::config::service::{
    normalize_app_target_key, slugify_id, strip_app_rule_icons, validate_profile_id,
};
use crate::services::config::{backup_corrupt_config_file, ConfigStore, MihomoVersionCache};
use crate::services::service::UdpOffloadCache;
use crate::services::status::detect_geodb_in_dirs;
use crate::services::tunnel::state::LiveRuntime;
use crate::services::tunnel::{execute_plan, ReloadGate, TeardownExecutor, TeardownResult};
use lark_core::config_generator::GeoDbStatus;
use lark_core::diagnostics::{AppErrorPayload, Warning};
use lark_core::error::{AppError, AppResult};
use lark_core::models::{
    AppRule, AppSettings, AppTarget, ConnectionState, Ipv6Policy, NetworkRule, Profile, ProfileId, RuleAction,
    RuleMatchType, ThemeMode,
};
use lark_core::session::{
    plan_teardown, ColdRestartPlan, DesiredSession, KillSwitchOutcome, KillSwitchStatus, KillSwitchTeardownAction,
    ProtectionStep, SessionSignatures, ShieldState, SignatureInput, TeardownContext, TeardownTrigger, TransitionPlan,
    TransitionTrigger,
};

fn kill_switch(blocked: bool, warning: Option<Warning>) -> KillSwitchStatus {
    KillSwitchStatus { blocked, warning }
}

#[test]
fn reload_gate_tracks_generations_and_cancels_pending() {
    let gate = ReloadGate::new();

    let first = gate.advance();
    assert_eq!(first, 1);
    assert!(gate.is_current(first));

    let second = gate.advance();
    assert_eq!(second, 2);
    assert!(!gate.is_current(first));
    assert!(gate.is_current(second));

    gate.cancel_pending();
    assert!(!gate.is_current(second));

    let third = gate.advance();
    assert!(third > second);
    assert!(gate.is_current(third));
}

#[test]
fn mihomo_version_cache_defaults_and_preserves_existing_on_set_if_missing() {
    let cache = MihomoVersionCache::new();

    let initial = cache.snapshot();
    assert_eq!(initial.version, None);
    assert!(initial.meets_min_version);

    cache.set_if_missing("1.19.34".to_string(), true);
    let after_first = cache.snapshot();
    assert_eq!(after_first.version.as_deref(), Some("1.19.34"));
    assert!(after_first.meets_min_version);

    // Must not overwrite an already-populated version entry.
    cache.set_if_missing("1.18.0".to_string(), false);
    let after_second = cache.snapshot();
    assert_eq!(after_second.version.as_deref(), Some("1.19.34"));
    assert!(after_second.meets_min_version);

    cache.set(Some("1.18.5".to_string()), false);
    let after_set = cache.snapshot();
    assert_eq!(after_set.version.as_deref(), Some("1.18.5"));
    assert!(!after_set.meets_min_version);

    cache.clear();
    let cleared = cache.snapshot();
    assert_eq!(cleared.version, None);
    assert!(cleared.meets_min_version);
}

#[test]
fn udp_offload_cache_returns_false_in_isolated_mode_and_invalidates() {
    let cache = UdpOffloadCache::new();
    assert!(!cache.get_or_probe(true));
    cache.invalidate();
    assert!(!cache.get_or_probe(true));
}

#[test]
fn validates_safe_profile_ids() {
    assert!(validate_profile_id("11111111-2222-3333-4444-555555555555").is_ok());
    assert!(validate_profile_id("node_1.prod").is_ok());
    assert!(validate_profile_id("").is_err());
    assert!(validate_profile_id("..").is_err());
    assert!(validate_profile_id("../escape").is_err());
    assert!(validate_profile_id("a..b").is_err());
    assert!(validate_profile_id("id with space").is_err());
}

#[test]
fn normalizes_app_targets_case_insensitively_and_strips_icons() {
    let t1 = AppTarget::ExactPath {
        path: r"C:\Program Files\App\App.EXE".to_string(),
    };
    let t2 = AppTarget::ExactPath {
        path: "c:/program files/app/app.exe".to_string(),
    };
    assert_eq!(normalize_app_target_key(&t1), normalize_app_target_key(&t2));

    let p1 = AppTarget::PathPrefix {
        prefix: r"C:\Games\MyGame\".to_string(),
    };
    let p2 = AppTarget::PathPrefix {
        prefix: "c:/games/mygame".to_string(),
    };
    assert_eq!(normalize_app_target_key(&p1), normalize_app_target_key(&p2));

    let rules = vec![AppRule {
        id: "app-1".into(),
        display_name: "App".to_string(),
        target: t1,
        enabled: true,
        kill_switch: false,
        kill_switch_persistent: false,
        tcp_only: false,
        pinned: true,
        icon_data_url: Some("data:image/png;base64,AAAA".to_string()),
    }];
    let light = strip_app_rule_icons(&rules);
    assert!(light[0].icon_data_url.is_none());
    assert_eq!(light[0].id.as_str(), "app-1");
}

#[test]
fn backs_up_corrupt_config_and_detects_geodb_files() {
    let dir = std::env::temp_dir().join(format!("lark-svc-unit-{}", Uuid::new_v4()));
    let cfg_dir = dir.join("config");
    let bin_dir = dir.join("bin");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    std::fs::create_dir_all(&bin_dir).unwrap();

    let corrupt_settings = cfg_dir.join("settings.json");
    std::fs::write(&corrupt_settings, "{corrupt json").unwrap();
    let bak = backup_corrupt_config_file(&dir, &["settings.json"]).unwrap();
    assert_eq!(
        bak.file_name().and_then(|s| s.to_str()),
        Some("settings.json.corrupt.bak")
    );
    assert_eq!(std::fs::read_to_string(&bak).unwrap(), "{corrupt json");

    let empty_geo = detect_geodb_in_dirs(std::slice::from_ref(&bin_dir));
    assert_eq!(
        empty_geo,
        GeoDbStatus {
            has_geosite: false,
            has_mmdb: false,
            has_geoip_dat: false,
        }
    );

    std::fs::write(bin_dir.join("geosite.dat"), b"geosite").unwrap();
    std::fs::write(bin_dir.join("geoip.dat"), b"geoip").unwrap();
    let dat_geo = detect_geodb_in_dirs(std::slice::from_ref(&bin_dir));
    assert_eq!(
        dat_geo,
        GeoDbStatus {
            has_geosite: true,
            has_mmdb: false,
            has_geoip_dat: true,
        }
    );

    // Runtime-only detection must stay empty until GeoDB files are actually synced into runtime_dir.
    let runtime_dir = dir.join("runtime");
    std::fs::create_dir_all(&runtime_dir).unwrap();
    assert_eq!(
        detect_geodb_in_dirs(std::slice::from_ref(&runtime_dir)),
        GeoDbStatus {
            has_geosite: false,
            has_mmdb: false,
            has_geoip_dat: false,
        }
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn slugify_id_truncates_long_display_names_within_limit() {
    let long_name = "VeryLongApplicationDisplayName".repeat(5);
    let id = slugify_id(&long_name);
    assert!(id.len() <= 64, "slugified id exceeded 64 bytes: {id}");
    assert!(id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));

    let empty_id = slugify_id("!!!");
    assert!(empty_id.starts_with("app-"));
    assert!(empty_id.len() <= 64);
}

#[derive(Default)]
struct RecordingTeardownExecutor {
    calls: Vec<ProtectionStep>,
    fail_kill_switch: Option<String>,
    committed_outcomes: Vec<KillSwitchOutcome>,
}

impl TeardownExecutor for RecordingTeardownExecutor {
    async fn apply_kill_switch(&mut self, action: KillSwitchTeardownAction) -> AppResult<bool> {
        self.calls.push(ProtectionStep::ApplyKillSwitch(action));
        if let Some(detail) = self.fail_kill_switch.clone() {
            return Err(AppError::Firewall(detail));
        }
        Ok(true)
    }

    async fn clear_dns(&mut self) {
        self.calls.push(ProtectionStep::ClearProtectedDnsNrpt);
    }

    async fn commit_end(&mut self, kill_switch: &KillSwitchOutcome) {
        self.calls.push(ProtectionStep::CommitSessionEnd);
        self.committed_outcomes.push(kill_switch.clone());
    }

    async fn stop_mihomo(&mut self) {
        self.calls.push(ProtectionStep::StopMihomoHandles);
    }

    async fn stop_interceptor(&mut self) {
        self.calls.push(ProtectionStep::StopInterceptor);
    }

    async fn notify_disconnect(&mut self) {
        self.calls.push(ProtectionStep::NotifyModulesDisconnected);
    }

    async fn notify_shutdown(&mut self) {
        self.calls.push(ProtectionStep::NotifyModulesShutdown);
    }

    async fn clear_streams(&mut self) {
        self.calls.push(ProtectionStep::EmitClearedStreams);
    }
}

fn full_teardown_ctx(trigger: TeardownTrigger) -> TeardownContext {
    TeardownContext {
        trigger,
        had_protected_dns: true,
        has_kill_switch_rules: true,
    }
}

fn continue_policy_triggers() -> Vec<TeardownTrigger> {
    vec![
        TeardownTrigger::UserDisconnect { module_reason: None },
        TeardownTrigger::AppShutdown,
        TeardownTrigger::WatchdogMihomoExited,
        TeardownTrigger::ConnectErrorRollback {
            error: lark_core::diagnostics::AppErrorPayload::MihomoNotFound,
            apply_disconnected_kill_switch: true,
            shield: lark_core::session::ShieldState::default(),
        },
        TeardownTrigger::ColdRestartPrevious,
    ]
}

#[tokio::test]
async fn execute_teardown_plan_runs_every_planned_step_in_order() {
    let mut triggers = continue_policy_triggers();
    triggers.extend([
        TeardownTrigger::UpgradePauseMihomo {
            session_was_active: true,
        },
        TeardownTrigger::UpgradePauseProxifyre,
    ]);

    for trigger in triggers {
        let plan = plan_teardown(&full_teardown_ctx(trigger.clone()));
        let mut executor = RecordingTeardownExecutor::default();
        let result = execute_plan(&plan, &mut executor).await;
        assert!(matches!(result, TeardownResult::Completed), "trigger={trigger:?}");
        assert_eq!(executor.calls, plan.steps, "trigger={trigger:?}");

        let expected_outcome = if plan
            .steps
            .iter()
            .any(|step| matches!(step, ProtectionStep::ApplyKillSwitch(_)))
        {
            KillSwitchOutcome::Applied { blocked: true }
        } else {
            KillSwitchOutcome::NotAttempted
        };
        for outcome in &executor.committed_outcomes {
            assert_eq!(*outcome, expected_outcome, "trigger={trigger:?}");
        }
    }
}

#[tokio::test]
async fn execute_teardown_plan_aborts_upgrade_pause_when_kill_switch_fails() {
    for trigger in [
        TeardownTrigger::UpgradePauseMihomo {
            session_was_active: true,
        },
        TeardownTrigger::UpgradePauseProxifyre,
    ] {
        let plan = plan_teardown(&full_teardown_ctx(trigger.clone()));
        let mut executor = RecordingTeardownExecutor {
            fail_kill_switch: Some("wfp unavailable".to_string()),
            ..RecordingTeardownExecutor::default()
        };

        let TeardownResult::AbortedOnKillSwitch(err) = execute_plan(&plan, &mut executor).await else {
            panic!("upgrade pause must abort on Kill-Switch failure ({trigger:?})");
        };
        assert!(err.to_string().contains("wfp unavailable"));
        assert_eq!(
            executor.calls,
            vec![ProtectionStep::ApplyKillSwitch(KillSwitchTeardownAction::EngageBlock)],
            "must never tear down DNS, mihomo, or interceptor after KS failure ({trigger:?})"
        );
    }
}

#[tokio::test]
async fn execute_teardown_plan_continues_cleanup_and_reports_kill_switch_failure() {
    for trigger in continue_policy_triggers() {
        let plan = plan_teardown(&full_teardown_ctx(trigger.clone()));
        let mut executor = RecordingTeardownExecutor {
            fail_kill_switch: Some("service stopped".to_string()),
            ..RecordingTeardownExecutor::default()
        };

        let result = execute_plan(&plan, &mut executor).await;
        assert!(matches!(result, TeardownResult::Completed), "trigger={trigger:?}");
        assert_eq!(executor.calls, plan.steps, "trigger={trigger:?}");
        for outcome in &executor.committed_outcomes {
            assert!(
                matches!(outcome, KillSwitchOutcome::Failed { detail } if detail.contains("service stopped")),
                "trigger={trigger:?} outcome={outcome:?}"
            );
        }
    }
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn make_profile(id: &str, protocol: &str, server: &str, port: u16) -> Profile {
    Profile {
        id: ProfileId::from(id),
        name: format!("Node {id}"),
        protocol: protocol.to_string(),
        server: server.to_string(),
        port,
        supports_ipv6: false,
        source_format: None,
        subscription_url: None,
        latency_ms: None,
        extra_fields: Map::new(),
        updated_at: "2026-01-01T00:00:00Z".to_string(),
    }
}

fn make_app_rule(
    id: &str,
    path: &str,
    enabled: bool,
    kill_switch: bool,
    kill_switch_persistent: bool,
    tcp_only: bool,
) -> AppRule {
    AppRule {
        id: id.into(),
        display_name: format!("App {id}"),
        target: AppTarget::ExactPath { path: path.to_string() },
        enabled,
        kill_switch,
        kill_switch_persistent,
        tcp_only,
        pinned: false,
        icon_data_url: None,
    }
}

fn make_network_rule(
    id: &str,
    match_type: RuleMatchType,
    value: &str,
    action: RuleAction,
    enabled: bool,
) -> NetworkRule {
    NetworkRule {
        id: id.into(),
        match_type,
        value: value.to_string(),
        action,
        enabled,
        comment: None,
    }
}

fn make_desired_session(profile: &Profile, signatures: SessionSignatures) -> DesiredSession {
    DesiredSession {
        profile_id: profile.id.clone(),
        mihomo_binary_path: PathBuf::from(r"C:\Tools\mihomo.exe"),
        standard_port: 10808,
        strict_port: 10809,
        protected_dns: false,
        has_enabled_apps: true,
        has_kill_switch_rules: true,
        signatures,
    }
}

#[tokio::test]
async fn config_store_persist_settings_preserves_active_profile_and_tracks_routing_changes() {
    let temp = TempDirGuard::new("lark-cfg-persist");
    let storage = PortableStorage::from_dir(temp.path.clone());
    let (store, warnings) = ConfigStore::new(storage.clone());
    assert!(warnings.is_empty());

    let p1 = make_profile("profile-1", "vless", "192.0.2.10", 443);
    let p2 = make_profile("profile-2", "vless", "198.51.100.20", 443);
    store.import_profiles(&[p1, p2]).await.unwrap();
    store.set_active_profile(&ProfileId::from("profile-2")).await.unwrap();

    // Stale client active_profile_id must be overwritten by backend-authoritative profile-2.
    let mut non_routing_update = store.settings().await;
    non_routing_update.active_profile_id = Some(ProfileId::from("stale-profile"));
    non_routing_update.minimize_to_tray = false;
    non_routing_update.theme = ThemeMode::Dark;

    let routing_changed = store.persist_settings(&mut non_routing_update).await.unwrap();
    assert!(!routing_changed);
    assert_eq!(
        non_routing_update.active_profile_id.as_ref().map(ProfileId::as_str),
        Some("profile-2")
    );
    assert!(!store.try_minimize_to_tray());

    let on_disk = storage.load_settings().unwrap();
    assert_eq!(
        on_disk.active_profile_id.as_ref().map(ProfileId::as_str),
        Some("profile-2")
    );
    assert!(!on_disk.minimize_to_tray);
    assert_eq!(on_disk.theme, ThemeMode::Dark);

    // Routing-relevant changes must return true and keep active_profile_id intact.
    let mut routing_update = store.settings().await;
    routing_update.active_profile_id = None;
    routing_update.protected_dns = true;
    routing_update.ru_direct = false;

    let routing_changed = store.persist_settings(&mut routing_update).await.unwrap();
    assert!(routing_changed);
    assert_eq!(
        routing_update.active_profile_id.as_ref().map(ProfileId::as_str),
        Some("profile-2")
    );

    let on_disk = storage.load_settings().unwrap();
    assert_eq!(
        on_disk.active_profile_id.as_ref().map(ProfileId::as_str),
        Some("profile-2")
    );
    assert!(on_disk.protected_dns);
    assert!(!on_disk.ru_direct);
}

#[tokio::test]
async fn config_store_resolve_connect_inputs_handles_empty_unset_and_stale_active_profile() {
    let temp = TempDirGuard::new("lark-cfg-resolve");
    let storage = PortableStorage::from_dir(temp.path.clone());
    let (empty_store, warnings) = ConfigStore::new(storage.clone());
    assert!(warnings.is_empty());

    let Err(err) = empty_store.resolve_connect_inputs().await else {
        panic!("empty store must fail with NoActiveProfile");
    };
    assert!(matches!(err, AppError::Coded(AppErrorPayload::NoActiveProfile)));

    // Unset active_profile_id falls back to first profile and persists it.
    let profile = make_profile("fallback-1", "vless", "203.0.113.30", 443);
    storage.save_profile(&profile).unwrap();
    let unset_settings = AppSettings {
        active_profile_id: None,
        ..AppSettings::default()
    };
    storage.save_settings(&unset_settings).unwrap();

    let (unset_store, _) = ConfigStore::new(storage.clone());
    let inputs = unset_store.resolve_connect_inputs().await.unwrap();
    assert_eq!(inputs.profile.id.as_str(), "fallback-1");
    assert_eq!(
        inputs.settings.active_profile_id.as_ref().map(ProfileId::as_str),
        Some("fallback-1")
    );
    assert_eq!(
        storage
            .load_settings()
            .unwrap()
            .active_profile_id
            .as_ref()
            .map(ProfileId::as_str),
        Some("fallback-1")
    );

    // Stale active_profile_id falls back to first existing profile and overwrites settings.json.
    let stale_settings = AppSettings {
        active_profile_id: Some(ProfileId::from("deleted-profile")),
        ..AppSettings::default()
    };
    storage.save_settings(&stale_settings).unwrap();

    let (stale_store, _) = ConfigStore::new(storage.clone());
    let inputs = stale_store.resolve_connect_inputs().await.unwrap();
    assert_eq!(inputs.profile.id.as_str(), "fallback-1");
    assert_eq!(
        stale_store
            .settings()
            .await
            .active_profile_id
            .as_ref()
            .map(ProfileId::as_str),
        Some("fallback-1")
    );
    assert_eq!(
        storage
            .load_settings()
            .unwrap()
            .active_profile_id
            .as_ref()
            .map(ProfileId::as_str),
        Some("fallback-1")
    );
}

#[tokio::test]
async fn config_store_set_active_profile_validates_existence_and_persists() {
    let temp = TempDirGuard::new("lark-cfg-active");
    let storage = PortableStorage::from_dir(temp.path.clone());
    let (store, _) = ConfigStore::new(storage.clone());

    let p1 = make_profile("node-a", "vless", "192.0.2.11", 443);
    let p2 = make_profile("node-b", "vless", "198.51.100.22", 8443);
    store.import_profiles(&[p1, p2]).await.unwrap();

    let missing_id = ProfileId::from("does-not-exist");
    let Err(err) = store.set_active_profile(&missing_id).await else {
        panic!("unknown profile id must return ProfileNotFound");
    };
    assert!(matches!(
        err,
        AppError::Coded(AppErrorPayload::ProfileNotFound { profile_id }) if profile_id == "does-not-exist"
    ));
    assert_eq!(
        store.settings().await.active_profile_id.as_ref().map(ProfileId::as_str),
        Some("node-a")
    );

    store.set_active_profile(&ProfileId::from("node-b")).await.unwrap();
    assert_eq!(
        store.settings().await.active_profile_id.as_ref().map(ProfileId::as_str),
        Some("node-b")
    );
    assert_eq!(
        storage
            .load_settings()
            .unwrap()
            .active_profile_id
            .as_ref()
            .map(ProfileId::as_str),
        Some("node-b")
    );
}

#[tokio::test]
async fn config_store_record_profile_latency_updates_existing_only() {
    let temp = TempDirGuard::new("lark-cfg-latency");
    let storage = PortableStorage::from_dir(temp.path.clone());
    let (store, _) = ConfigStore::new(storage);

    let p1 = make_profile("lat-1", "vless", "192.0.2.50", 443);
    store.import_profiles(&[p1]).await.unwrap();

    assert!(store.record_profile_latency(&ProfileId::from("lat-1"), Some(42)).await);
    assert_eq!(store.read().await.profiles[0].latency_ms, Some(42));

    assert!(store.record_profile_latency(&ProfileId::from("lat-1"), None).await);
    assert_eq!(store.read().await.profiles[0].latency_ms, None);

    assert!(
        !store
            .record_profile_latency(&ProfileId::from("unknown"), Some(15))
            .await
    );
}

#[test]
fn config_store_recovers_from_corrupt_settings_with_backup_and_warning() {
    let temp = TempDirGuard::new("lark-cfg-corrupt");
    let cfg_dir = temp.path.join("config");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    std::fs::write(cfg_dir.join("settings.json"), "{invalid json").unwrap();

    let storage = PortableStorage::from_dir(temp.path.clone());
    let (store, warnings) = ConfigStore::new(storage);

    let backup_path = cfg_dir.join("settings.json.corrupt.bak");
    assert!(backup_path.is_file());
    assert_eq!(std::fs::read_to_string(&backup_path).unwrap(), "{invalid json");

    assert!(store.try_minimize_to_tray());
    assert!(warnings.iter().any(|warning| matches!(
        warning,
        Warning::ConfigParseError {
            file_name,
            backup_name,
            ..
        } if file_name == "settings.json" && backup_name.as_deref() == Some("settings.json.corrupt.bak")
    )));
}

#[tokio::test]
async fn live_runtime_cold_connect_shield_failure_rolls_back_fail_closed() {
    let runtime = LiveRuntime::new(Vec::new());
    assert_eq!(runtime.connection_state().await, ConnectionState::Disconnected);

    let outcome = runtime.begin_connect().await;
    assert_eq!(outcome.previous_state, ConnectionState::Disconnected);
    assert!(!outcome.was_already_active);
    assert_eq!(runtime.connection_state().await, ConnectionState::Connecting);
    assert!(!runtime.is_kill_switch_blocked().await);

    let shield_warning = Warning::KillSwitchEngageFailed {
        detail: "filter apply failed".to_string(),
    };
    runtime
        .set_shield(
            ShieldState {
                kill_switch_engaged: true,
                transient_shield_engaged: false,
            },
            Some(shield_warning.clone()),
        )
        .await;
    assert!(runtime.is_kill_switch_blocked().await);

    let connecting_view = runtime.snapshot_for_status().await;
    assert_eq!(connecting_view.connection_state, ConnectionState::Connecting);
    assert!(connecting_view.kill_switch_blocked);
    assert!(connecting_view.runtime_warnings.contains(&shield_warning));
    assert_eq!(connecting_view.last_error, None);

    let error = AppErrorPayload::MihomoNotFound;
    let preserved = runtime
        .rollback_shield(error.clone(), kill_switch(true, Some(shield_warning.clone())))
        .await;
    assert!(!preserved);
    assert_eq!(runtime.connection_state().await, ConnectionState::Error);

    let error_view = runtime.snapshot_for_status().await;
    assert_eq!(error_view.connection_state, ConnectionState::Error);
    assert!(error_view.kill_switch_blocked);
    assert!(error_view.runtime_warnings.contains(&shield_warning));
    assert_eq!(error_view.last_error, Some(error));
}

#[tokio::test]
async fn live_runtime_clear_idle_error_preserves_kill_switch_state_and_warnings() {
    let runtime = LiveRuntime::new(Vec::new());
    runtime.begin_connect().await;

    let ks_warning = Warning::KillSwitchEngageFailed {
        detail: "partial rule failure".to_string(),
    };
    let target_warning = Warning::KillSwitchTargetUnresolved {
        app_name: "ExampleApp".to_string(),
        target: r"C:\Program Files\Example\app.exe".to_string(),
    };
    runtime
        .rollback_shield(
            AppErrorPayload::MihomoNotFound,
            kill_switch(true, Some(ks_warning.clone())),
        )
        .await;
    runtime
        .set_idle_kill_switch(
            kill_switch(true, Some(ks_warning.clone())),
            vec![target_warning.clone()],
        )
        .await;

    runtime.clear_idle_error().await;

    let view = runtime.snapshot_for_status().await;
    assert_eq!(view.connection_state, ConnectionState::Disconnected);
    assert_eq!(view.last_error, None);
    assert!(view.kill_switch_blocked);
    assert!(view.runtime_warnings.contains(&ks_warning));
    assert!(view.runtime_warnings.contains(&target_warning));
}

#[tokio::test]
async fn live_runtime_updates_target_warnings_and_filters_scm_interceptor_warnings() {
    let runtime = LiveRuntime::new(Vec::new());
    let first_target = Warning::KillSwitchTargetUnresolved {
        app_name: "AppOne".to_string(),
        target: r"C:\Program Files\Example\one.exe".to_string(),
    };
    let second_target = Warning::KillSwitchTargetTruncated {
        app_name: "AppTwo".to_string(),
        limit: 64,
        total: Some(90),
    };

    runtime
        .set_idle_kill_switch(KillSwitchStatus::default(), vec![first_target.clone()])
        .await;
    assert_eq!(runtime.snapshot_for_status().await.runtime_warnings, vec![first_target]);

    runtime
        .set_idle_kill_switch(KillSwitchStatus::default(), vec![second_target.clone()])
        .await;
    runtime
        .set_interceptor(InterceptorState {
            active: true,
            version: Some("1.2.3".to_string()),
            driver_running: true,
            warnings: vec![Warning::ProxifyreNotInstalled, Warning::InterceptorDegraded],
        })
        .await;

    let view = runtime.snapshot_for_status().await;
    assert!(view.interceptor_active);
    assert_eq!(view.interceptor_version.as_deref(), Some("1.2.3"));
    assert!(!view.runtime_warnings.contains(&Warning::ProxifyreNotInstalled));
    assert!(view.runtime_warnings.contains(&Warning::InterceptorDegraded));
    assert!(view.runtime_warnings.contains(&second_target));
}

#[tokio::test]
async fn live_runtime_plan_transition_returns_cold_restart_when_idle_or_connecting() {
    let runtime = LiveRuntime::new(Vec::new());
    let settings = AppSettings::default();
    let profile = make_profile("plan-1", "vless", "192.0.2.15", 443);
    let hooks = ModuleHooksSnapshot::default();
    let signatures = SessionSignatures::compute(&SignatureInput {
        settings: &settings,
        profile: &profile,
        app_rules: &[],
        network_rules: &[],
        module_hooks: &hooks,
        bound_physical_interface: None,
        virtual_interface_aliases: &[],
    });
    let desired = make_desired_session(&profile, signatures);
    let expected = TransitionPlan::ColdRestart(ColdRestartPlan {
        engage_kill_switch_block: true,
        engage_reload_shield: false,
    });

    assert_eq!(
        runtime
            .plan_transition(&desired, TransitionTrigger::ConfigChanged)
            .await,
        expected
    );

    runtime.begin_connect().await;
    assert_eq!(
        runtime
            .plan_transition(&desired, TransitionTrigger::ProfileSwitched)
            .await,
        expected
    );

    runtime
        .rollback_shield(AppErrorPayload::MihomoNotFound, KillSwitchStatus::default())
        .await;
    assert_eq!(
        runtime.plan_transition(&desired, TransitionTrigger::Connect).await,
        expected
    );
}

#[test]
fn session_signatures_isolate_profile_routing_proxifyre_and_kill_switch_changes() {
    let base_settings = AppSettings::default();
    let base_profile = make_profile("sig-1", "vless", "192.0.2.10", 443);
    let base_apps = vec![
        make_app_rule(
            "app-proxy",
            r"C:\Program Files\Example\app.exe",
            true,
            false,
            false,
            false,
        ),
        make_app_rule("app-ks", r"C:\Program Files\Other\other.exe", false, false, true, false),
    ];
    let base_network_rules = vec![make_network_rule(
        "rule-1",
        RuleMatchType::DomainSuffix,
        "example.com",
        RuleAction::Proxy,
        true,
    )];
    let base_hooks = ModuleHooksSnapshot {
        top_priority_direct_domains: vec!["corp.example".to_string(), "direct.example".to_string()],
        top_priority_dns_domains: Some(vec!["corp.example".to_string()]),
        top_priority_direct_dns_servers: vec!["10.10.0.53".to_string()],
        interceptor_excludes: vec![r"C:\Program Files\Excluded\".to_string()],
        outbound_interface_override: Some("Ethernet".to_string()),
        block_inbound_interfaces: vec!["VirtualA".to_string()],
        virtual_adapter_keywords: Vec::new(),
    };
    let base_virtual = vec!["VirtualA".to_string()];

    let base_sig = SessionSignatures::compute(&SignatureInput {
        settings: &base_settings,
        profile: &base_profile,
        app_rules: &base_apps,
        network_rules: &base_network_rules,
        module_hooks: &base_hooks,
        bound_physical_interface: Some("Ethernet"),
        virtual_interface_aliases: &base_virtual,
    });

    // Profile change flips ONLY `profile`.
    let changed_profile = make_profile("sig-1", "vless", "198.51.100.20", 8443);
    let sig_profile = SessionSignatures::compute(&SignatureInput {
        settings: &base_settings,
        profile: &changed_profile,
        app_rules: &base_apps,
        network_rules: &base_network_rules,
        module_hooks: &base_hooks,
        bound_physical_interface: Some("Ethernet"),
        virtual_interface_aliases: &base_virtual,
    });
    assert_ne!(sig_profile.profile, base_sig.profile);
    assert_eq!(sig_profile.routing, base_sig.routing);
    assert_eq!(sig_profile.proxifyre, base_sig.proxifyre);
    assert_eq!(sig_profile.kill_switch, base_sig.kill_switch);

    // Routing settings change flips ONLY `routing`.
    let routing_settings = AppSettings {
        ru_direct: false,
        block_quic: false,
        ipv6_policy: Ipv6Policy::ForceReject,
        ..base_settings.clone()
    };
    let sig_routing = SessionSignatures::compute(&SignatureInput {
        settings: &routing_settings,
        profile: &base_profile,
        app_rules: &base_apps,
        network_rules: &base_network_rules,
        module_hooks: &base_hooks,
        bound_physical_interface: Some("Ethernet"),
        virtual_interface_aliases: &base_virtual,
    });
    assert_ne!(sig_routing.routing, base_sig.routing);
    assert_eq!(sig_routing.profile, base_sig.profile);
    assert_eq!(sig_routing.proxifyre, base_sig.proxifyre);
    assert_eq!(sig_routing.kill_switch, base_sig.kill_switch);

    // Toggling enabled on a non-kill-switch app rule flips ONLY `proxifyre`.
    let mut proxifyre_apps = base_apps.clone();
    proxifyre_apps[0].enabled = false;
    let sig_proxifyre = SessionSignatures::compute(&SignatureInput {
        settings: &base_settings,
        profile: &base_profile,
        app_rules: &proxifyre_apps,
        network_rules: &base_network_rules,
        module_hooks: &base_hooks,
        bound_physical_interface: Some("Ethernet"),
        virtual_interface_aliases: &base_virtual,
    });
    assert_ne!(sig_proxifyre.proxifyre, base_sig.proxifyre);
    assert_eq!(sig_proxifyre.profile, base_sig.profile);
    assert_eq!(sig_proxifyre.routing, base_sig.routing);
    assert_eq!(sig_proxifyre.kill_switch, base_sig.kill_switch);

    // Toggling kill_switch on a disabled app rule flips ONLY `kill_switch`.
    let mut ks_apps = base_apps.clone();
    ks_apps[1].kill_switch = true;
    let sig_ks = SessionSignatures::compute(&SignatureInput {
        settings: &base_settings,
        profile: &base_profile,
        app_rules: &ks_apps,
        network_rules: &base_network_rules,
        module_hooks: &base_hooks,
        bound_physical_interface: Some("Ethernet"),
        virtual_interface_aliases: &base_virtual,
    });
    assert_ne!(sig_ks.kill_switch, base_sig.kill_switch);
    assert_eq!(sig_ks.profile, base_sig.profile);
    assert_eq!(sig_ks.routing, base_sig.routing);
    assert_eq!(sig_ks.proxifyre, base_sig.proxifyre);

    // Module routing hook change flips ONLY `routing`.
    let mut routing_hooks = base_hooks.clone();
    routing_hooks.top_priority_direct_dns_servers = vec!["192.168.1.1".to_string()];
    let sig_hook_routing = SessionSignatures::compute(&SignatureInput {
        settings: &base_settings,
        profile: &base_profile,
        app_rules: &base_apps,
        network_rules: &base_network_rules,
        module_hooks: &routing_hooks,
        bound_physical_interface: Some("Ethernet"),
        virtual_interface_aliases: &base_virtual,
    });
    assert_ne!(sig_hook_routing.routing, base_sig.routing);
    assert_eq!(sig_hook_routing.profile, base_sig.profile);
    assert_eq!(sig_hook_routing.proxifyre, base_sig.proxifyre);
    assert_eq!(sig_hook_routing.kill_switch, base_sig.kill_switch);

    // Module `block_inbound_interfaces` flips `proxifyre` and `kill_switch` only.
    let mut inbound_hooks = base_hooks.clone();
    inbound_hooks.block_inbound_interfaces = vec!["VirtualA".to_string(), "VirtualB".to_string()];
    let sig_hook_inbound = SessionSignatures::compute(&SignatureInput {
        settings: &base_settings,
        profile: &base_profile,
        app_rules: &base_apps,
        network_rules: &base_network_rules,
        module_hooks: &inbound_hooks,
        bound_physical_interface: Some("Ethernet"),
        virtual_interface_aliases: &base_virtual,
    });
    assert_ne!(sig_hook_inbound.proxifyre, base_sig.proxifyre);
    assert_ne!(sig_hook_inbound.kill_switch, base_sig.kill_switch);
    assert_eq!(sig_hook_inbound.profile, base_sig.profile);
    assert_eq!(sig_hook_inbound.routing, base_sig.routing);
}

#[tokio::test]
async fn execute_teardown_plan_never_stops_interceptor_on_abort_and_tracks_watchdog_rollback_edge_cases() {
    // UpgradePauseProxifyre aborts before StopInterceptor when Kill-Switch fails.
    let pause_plan = plan_teardown(&full_teardown_ctx(TeardownTrigger::UpgradePauseProxifyre));
    let mut abort_exec = RecordingTeardownExecutor {
        fail_kill_switch: Some("ks apply error".to_string()),
        ..RecordingTeardownExecutor::default()
    };
    assert!(matches!(
        execute_plan(&pause_plan, &mut abort_exec).await,
        TeardownResult::AbortedOnKillSwitch(_)
    ));
    assert!(!abort_exec.calls.contains(&ProtectionStep::StopInterceptor));

    // UpgradePauseProxifyre without Kill-Switch rules skips ApplyKillSwitch and stops interceptor.
    let pause_no_ks = plan_teardown(&TeardownContext {
        trigger: TeardownTrigger::UpgradePauseProxifyre,
        had_protected_dns: false,
        has_kill_switch_rules: false,
    });
    let mut ok_exec = RecordingTeardownExecutor::default();
    assert!(matches!(
        execute_plan(&pause_no_ks, &mut ok_exec).await,
        TeardownResult::Completed
    ));
    assert_eq!(ok_exec.calls, vec![ProtectionStep::StopInterceptor]);

    // WatchdogMihomoExited without Kill-Switch rules commits NotAttempted.
    let watchdog_no_ks = plan_teardown(&TeardownContext {
        trigger: TeardownTrigger::WatchdogMihomoExited,
        had_protected_dns: true,
        has_kill_switch_rules: false,
    });
    let mut watchdog_exec = RecordingTeardownExecutor::default();
    assert!(matches!(
        execute_plan(&watchdog_no_ks, &mut watchdog_exec).await,
        TeardownResult::Completed
    ));
    assert_eq!(watchdog_exec.committed_outcomes, vec![KillSwitchOutcome::NotAttempted]);
    assert!(watchdog_exec.calls.contains(&ProtectionStep::StopInterceptor));

    // ConnectErrorRollback reconciles Kill-Switch even when only the pre-connect shield is engaged.
    let shield_rollback = plan_teardown(&TeardownContext {
        trigger: TeardownTrigger::ConnectErrorRollback {
            error: AppErrorPayload::MihomoNotFound,
            apply_disconnected_kill_switch: false,
            shield: ShieldState {
                kill_switch_engaged: true,
                transient_shield_engaged: false,
            },
        },
        had_protected_dns: false,
        has_kill_switch_rules: false,
    });
    let mut shield_exec = RecordingTeardownExecutor::default();
    assert!(matches!(
        execute_plan(&shield_rollback, &mut shield_exec).await,
        TeardownResult::Completed
    ));
    assert_eq!(
        shield_exec.calls.first(),
        Some(&ProtectionStep::ApplyKillSwitch(
            KillSwitchTeardownAction::ReconcileUserDisconnect
        ))
    );

    // ConnectErrorRollback with no KS rules, no shield, and no disconnect KS skips ApplyKillSwitch.
    let bare_rollback = plan_teardown(&TeardownContext {
        trigger: TeardownTrigger::ConnectErrorRollback {
            error: AppErrorPayload::MihomoNotFound,
            apply_disconnected_kill_switch: false,
            shield: ShieldState::default(),
        },
        had_protected_dns: false,
        has_kill_switch_rules: false,
    });
    let mut bare_exec = RecordingTeardownExecutor::default();
    assert!(matches!(
        execute_plan(&bare_rollback, &mut bare_exec).await,
        TeardownResult::Completed
    ));
    assert_eq!(bare_exec.committed_outcomes, vec![KillSwitchOutcome::NotAttempted]);
    assert!(!bare_exec
        .calls
        .iter()
        .any(|step| matches!(step, ProtectionStep::ApplyKillSwitch(_))));
}

#[tokio::test]
async fn reconcile_after_service_install_clears_stale_kill_switch_warning_and_engages_block() {
    use std::ffi::c_void;
    use std::sync::Arc;

    use lark_ipc::{encode_message, ServiceResponse};
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{GetLastError, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE};
    use windows::Win32::Storage::FileSystem::{FlushFileBuffers, ReadFile, WriteFile, PIPE_ACCESS_DUPLEX};
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE, PIPE_WAIT,
    };

    use crate::infra::service_client::ServiceClient;
    use crate::infra::win32::handles::HandleGuard;
    use crate::infra::win32::strings::to_wide_null;
    use crate::modules::ModuleRegistry;
    use crate::services::events::EventSinkSlot;
    use crate::services::service::ServiceSupervisor;
    use crate::services::status::StatusService;
    use crate::services::tunnel::{ProtectionOps, TunnelController, TunnelDeps};

    let temp = TempDirGuard::new("lark-ks-reinstall");
    let dummy_exe = temp.path.join("example.exe");
    std::fs::write(&dummy_exe, b"MZ").unwrap();

    let storage = PortableStorage::from_dir(temp.path.clone());
    storage
        .save_app_rules(&[make_app_rule(
            "ks-app",
            &dummy_exe.to_string_lossy(),
            true,
            true,
            false,
            false,
        )])
        .unwrap();

    let pipe_name = format!(r"\\.\pipe\lark-test-ks-reinstall-{}", Uuid::new_v4());
    let service_client = ServiceClient::with_pipe_name(pipe_name.clone());
    let (config_store, warnings) = ConfigStore::new(storage);
    assert!(warnings.is_empty());
    let config_store = Arc::new(config_store);
    let live = Arc::new(LiveRuntime::new(Vec::new()));
    let mihomo_version_cache = Arc::new(MihomoVersionCache::new());
    let service_supervisor = Arc::new(ServiceSupervisor::new(service_client.clone()));
    let modules = Arc::new(ModuleRegistry::new());
    let event_sink = Arc::new(EventSinkSlot::new());
    let status = Arc::new(StatusService::new(
        Arc::clone(&config_store),
        Arc::clone(&live),
        Arc::clone(&mihomo_version_cache),
        Arc::clone(&service_supervisor),
        Arc::clone(&modules),
        Arc::clone(&event_sink),
    ));
    let protection = ProtectionOps::new(service_client);
    let controller = TunnelController::new(TunnelDeps {
        config: Arc::clone(&config_store),
        live: Arc::clone(&live),
        mihomo_version_cache,
        service_supervisor,
        modules,
        status,
        event_sink,
        protection,
    });

    // No pipe server running yet: disconnected reconcile records a Kill-Switch failure warning.
    controller.reconcile_disconnected_kill_switch().await;
    let initial = live.snapshot_for_status().await;
    assert_eq!(initial.connection_state, ConnectionState::Disconnected);
    assert!(!initial.kill_switch_blocked);
    assert!(initial
        .runtime_warnings
        .iter()
        .any(|w| matches!(w, Warning::KillSwitchEngageFailed { .. })));

    // Also simulate a stale idle Error phase (e.g. unauthorized caller from a prior service bind).
    live.begin_connect().await;
    live.rollback_shield(
        AppErrorPayload::ServiceUnauthorizedCaller,
        kill_switch(
            false,
            Some(Warning::KillSwitchEngageFailed {
                detail: "unauthorized caller".to_string(),
            }),
        ),
    )
    .await;
    assert_eq!(live.connection_state().await, ConnectionState::Error);

    let pipe_w = to_wide_null(&pipe_name);
    // SAFETY: `pipe_w` is NUL-terminated UTF-16 and all parameters match Win32 docs.
    let pipe_handle = unsafe {
        CreateNamedPipeW(
            PCWSTR(pipe_w.as_ptr()),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            65536,
            65536,
            0,
            None,
        )
    };
    assert!(
        pipe_handle != INVALID_HANDLE_VALUE && !pipe_handle.is_invalid(),
        "CreateNamedPipeW failed"
    );
    let raw_handle = pipe_handle.0 as usize;
    let server = std::thread::spawn(move || {
        let h = HANDLE(raw_handle as *mut c_void);
        let _guard = HandleGuard(h);
        // SAFETY: `h` is a valid pipe handle owned by `_guard`.
        let connected = match unsafe { ConnectNamedPipe(h, None) } {
            Ok(()) => true,
            Err(_) => {
                // SAFETY: Retrieving thread-local last error immediately after failure.
                unsafe { GetLastError() == ERROR_PIPE_CONNECTED }
            }
        };
        if !connected {
            return false;
        }
        let mut buf = [0u8; 65536];
        let mut read = 0u32;
        // SAFETY: `h` is connected and `buf` is valid writable memory.
        let _ = unsafe { ReadFile(h, Some(&mut buf), Some(&mut read), None) };
        let req_text = String::from_utf8_lossy(&buf[..read as usize]).into_owned();
        let resp = ServiceResponse::Ok {
            message: "engaged".to_string(),
        };
        if let Ok(bytes) = encode_message(&resp) {
            let mut written = 0u32;
            // SAFETY: `h` is connected and `bytes` is a valid readable slice.
            let _ = unsafe { WriteFile(h, Some(&bytes), Some(&mut written), None) };
            // SAFETY: `h` is a valid pipe handle.
            let _ = unsafe { FlushFileBuffers(h) };
        }
        // SAFETY: `h` is a valid pipe handle.
        let _ = unsafe { DisconnectNamedPipe(h) };
        read > 0 && req_text.contains("setKillSwitchState")
    });

    controller.reconcile_after_service_install(true).await;

    let handled = server.join().expect("pipe server thread panicked");
    assert!(handled, "expected SetKillSwitchState request on test pipe");

    let recovered = live.snapshot_for_status().await;
    assert_eq!(recovered.connection_state, ConnectionState::Disconnected);
    assert!(recovered.kill_switch_blocked);
    assert_eq!(recovered.last_error, None);
    assert!(!recovered
        .runtime_warnings
        .iter()
        .any(|w| matches!(w, Warning::KillSwitchEngageFailed { .. })));
}
