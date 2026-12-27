//! On-demand runtime component updater for `mihomo`, `ProxiFyre`, and GeoDB files.
//!
//! Serializes installs under `update_lock` and coordinates tunnel downtime exclusively
//! through `TunnelController`'s transactional upgrade pause and reconnect APIs.

use std::path::Path;
use std::sync::Arc;

use lark_core::error::{AppError, AppResult};
use lark_core::models::updater::{
    ComponentProgressEvent, ComponentUpdateResult, ComponentUpdateStage, ComponentsCheckReport, ManagedComponentId,
};
use lark_core::session::TransitionTrigger;
use tokio::sync::Mutex as AsyncMutex;
use tracing::warn;

use crate::infra::interceptor::proxifyre::resolve_proxifyre_exe_path;
use crate::infra::service_client::read_pe_file_version;
use crate::infra::updater::{self, ProxiFyreInstallerPreference, VerifiedProxiFyreInstaller};
use crate::services::blocking::run_blocking;
use crate::services::config::{
    probe_mihomo_binary_version, probe_mihomo_version_for_settings, ConfigStore, MihomoVersionCache,
};
use crate::services::service::ServiceSupervisor;
use crate::services::status::StatusService;
use crate::services::tunnel::{TunnelController, UpgradePauseKind};

/// Manages update checks and fail-closed upgrades for bundled runtime components.
pub struct ComponentUpdater {
    config: Arc<ConfigStore>,
    tunnel: Arc<TunnelController>,
    service_supervisor: Arc<ServiceSupervisor>,
    status: Arc<StatusService>,
    mihomo_version_cache: Arc<MihomoVersionCache>,
    update_lock: AsyncMutex<()>,
}

impl ComponentUpdater {
    pub(crate) fn new(
        config: Arc<ConfigStore>,
        tunnel: Arc<TunnelController>,
        service_supervisor: Arc<ServiceSupervisor>,
        status: Arc<StatusService>,
        mihomo_version_cache: Arc<MihomoVersionCache>,
    ) -> Self {
        Self {
            config,
            tunnel,
            service_supervisor,
            status,
            mihomo_version_cache,
            update_lock: AsyncMutex::new(()),
        }
    }

    pub async fn check_component_updates(&self) -> ComponentsCheckReport {
        let connected = self.tunnel.connection_state().await.is_running();
        let settings = self.config.settings().await;
        let proxy_port = connected.then_some(settings.standard_port);

        let mut mihomo_version = self.mihomo_version_cache.snapshot().version;
        if mihomo_version.is_none() {
            if let Some(probed) = probe_mihomo_version_for_settings(&settings, self.config.storage()).await {
                self.mihomo_version_cache
                    .set_if_missing(probed.version, probed.meets_min_version);
                mihomo_version = self.mihomo_version_cache.snapshot().version;
            }
        }

        let service_status = self.service_supervisor.query_status(&settings).await;
        let proxifyre_version = match service_status.proxifyre_version.clone() {
            Some(version) => Some(version),
            None => {
                let proxifyre_exe = resolve_proxifyre_exe_path(&settings);
                match tokio::task::spawn_blocking(move || read_pe_file_version(&proxifyre_exe)).await {
                    Ok(version) => version,
                    Err(err) => {
                        warn!("ProxiFyre PE version probe worker failed: {err}");
                        None
                    }
                }
            }
        };
        let ready_for_msi = service_status.proxifyre_installed && service_status.ndisrd_running;

        updater::check_component_updates(
            mihomo_version,
            proxifyre_version,
            ready_for_msi,
            self.config.storage().bin_dir(),
            proxy_port,
        )
        .await
    }

    pub async fn update_mihomo_component<F>(&self, on_progress: F) -> AppResult<ComponentUpdateResult>
    where
        F: Fn(ComponentProgressEvent) + Send + Sync + 'static,
    {
        let _update_guard = self.update_lock.lock().await;
        self.prepare_storage_for_update().await?;

        let downloads_dir = self.config.storage().runtime_dir().join("downloads");
        let bin_dir = self.config.storage().bin_dir();
        let target_exe = bin_dir.join("mihomo.exe");
        let proxy_port = self.active_local_proxy_port().await;

        let staged = updater::download_and_stage_mihomo(&downloads_dir, &bin_dir, proxy_port, |event| {
            on_progress(event);
        })
        .await?;
        let staged_exe = staged.path;
        let version = staged.version;

        emit_component_stage(
            &on_progress,
            ManagedComponentId::Mihomo,
            ComponentUpdateStage::Installing,
        );

        let was_active_before_pause = self.tunnel.connection_state().await.is_running();
        let pause = match self.tunnel.pause_for_component_upgrade(UpgradePauseKind::Mihomo).await {
            Ok(pause) => pause,
            Err(err) => {
                remove_file_best_effort(&staged_exe).await;
                return Err(err);
            }
        };

        let staged_for_swap = staged_exe.clone();
        let target_for_swap = target_exe.clone();
        let swap_result = run_blocking(
            |error| AppError::Storage(format!("mihomo install worker failed: {error}")),
            move || updater::replace_file(&staged_for_swap, &target_for_swap),
        )
        .await;

        if let Err(err) = swap_result {
            remove_file_best_effort(&staged_exe).await;
            if let Err(resume_err) = self.tunnel.resume_after_component_upgrade(pause).await {
                warn!("Failed to resume tunnel after failed component update: {resume_err}");
            }
            return Err(err);
        }

        // Reset custom mihomo_path so Lark uses the freshly updated bundled bin/mihomo.exe.
        self.config.clear_custom_mihomo_path_if_set().await;
        let probed = match probe_mihomo_binary_version(target_exe).await {
            Some(result) => result,
            None => {
                warn!("Could not probe updated mihomo binary version; evaluating downloaded tag '{version}' instead");
                crate::infra::mihomo::parse_mihomo_version(&version)
            }
        };
        self.mihomo_version_cache
            .set(Some(probed.version), probed.meets_min_version);

        if was_active_before_pause {
            emit_component_stage(
                &on_progress,
                ManagedComponentId::Mihomo,
                ComponentUpdateStage::Reconnecting,
            );
        }

        let reconnected = self.tunnel.resume_after_component_upgrade(pause).await?;

        emit_component_stage(&on_progress, ManagedComponentId::Mihomo, ComponentUpdateStage::Done);
        Ok(ComponentUpdateResult {
            component: ManagedComponentId::Mihomo,
            version,
            reconnected,
        })
    }

    pub async fn update_proxifyre_component<F>(&self, on_progress: F) -> AppResult<ComponentUpdateResult>
    where
        F: Fn(ComponentProgressEvent) + Send + Sync + 'static,
    {
        let _update_guard = self.update_lock.lock().await;
        let storage_for_check = self.config.storage().clone();
        let writable = match tokio::task::spawn_blocking(move || storage_for_check.check_writable().is_writable()).await
        {
            Ok(writable) => writable,
            Err(err) => {
                warn!("Storage writability check worker failed: {err}");
                false
            }
        };
        let downloads_dir = if writable {
            self.config.storage().runtime_dir().join("downloads")
        } else {
            std::env::temp_dir().join("lark-downloads")
        };

        let settings = self.config.settings().await;
        let service_before = self.service_supervisor.query_status(&settings).await;
        let preference = if service_before.proxifyre_installed && service_before.ndisrd_running {
            ProxiFyreInstallerPreference::PreferMsiUpgrade
        } else {
            ProxiFyreInstallerPreference::PreferSetupExe
        };
        let proxy_port = self.active_local_proxy_port().await;

        let VerifiedProxiFyreInstaller {
            path: installer_path,
            format: installer_format,
            version,
        } = updater::download_and_verify_proxifyre(&downloads_dir, preference, proxy_port, |event| {
            on_progress(event);
        })
        .await?;

        let was_active_before_pause = self.tunnel.connection_state().await.is_running();
        let has_enabled_apps_before_pause = self.config.read().await.app_rules.iter().any(|rule| rule.enabled);
        let pause = match self
            .tunnel
            .pause_for_component_upgrade(UpgradePauseKind::Proxifyre)
            .await
        {
            Ok(pause) => pause,
            Err(err) => {
                remove_file_best_effort(&installer_path).await;
                return Err(err);
            }
        };

        emit_component_stage(
            &on_progress,
            ManagedComponentId::Proxifyre,
            ComponentUpdateStage::Installing,
        );

        let installer_for_run = installer_path.clone();
        let install_result = run_blocking(
            |error| AppError::Interceptor(format!("ProxiFyre installer worker failed: {error}")),
            move || updater::run_elevated_proxifyre_installer(&installer_for_run, installer_format),
        )
        .await;

        remove_file_best_effort(&installer_path).await;

        if let Err(err) = install_result {
            if let Err(resume_err) = self.tunnel.resume_after_component_upgrade(pause).await {
                warn!("Failed to resume tunnel after failed component update: {resume_err}");
            }
            return Err(err);
        }

        if was_active_before_pause && has_enabled_apps_before_pause {
            emit_component_stage(
                &on_progress,
                ManagedComponentId::Proxifyre,
                ComponentUpdateStage::Reconnecting,
            );
        }

        let reconnected = self.tunnel.resume_after_component_upgrade(pause).await?;

        emit_component_stage(&on_progress, ManagedComponentId::Proxifyre, ComponentUpdateStage::Done);
        Ok(ComponentUpdateResult {
            component: ManagedComponentId::Proxifyre,
            version,
            reconnected,
        })
    }

    pub async fn update_geodb_component<F>(&self, on_progress: F) -> AppResult<ComponentUpdateResult>
    where
        F: Fn(ComponentProgressEvent) + Send + Sync + 'static,
    {
        let _update_guard = self.update_lock.lock().await;
        self.prepare_storage_for_update().await?;

        let downloads_dir = self.config.storage().runtime_dir().join("downloads");
        let bin_dir = self.config.storage().bin_dir();
        let proxy_port = self.active_local_proxy_port().await;

        let tag = updater::download_and_install_geodb(&downloads_dir, &bin_dir, proxy_port, |event| {
            on_progress(event);
        })
        .await?;

        let mut reconnected = false;
        if self.tunnel.connection_state().await.is_active() {
            emit_component_stage(
                &on_progress,
                ManagedComponentId::Geodb,
                ComponentUpdateStage::Reconnecting,
            );
            // `TransitionTrigger::GeoDbUpdated` guarantees mihomo reloads to pick up new GeoDB files.
            if self.tunnel.reconnect_if_active(TransitionTrigger::GeoDbUpdated).await? {
                reconnected = true;
            } else {
                self.status.emit_status().await;
            }
        } else {
            self.status.emit_status().await;
        }

        emit_component_stage(&on_progress, ManagedComponentId::Geodb, ComponentUpdateStage::Done);
        Ok(ComponentUpdateResult {
            component: ManagedComponentId::Geodb,
            version: tag,
            reconnected,
        })
    }

    async fn active_local_proxy_port(&self) -> Option<u16> {
        if self.tunnel.connection_state().await.is_running() {
            Some(self.config.read().await.settings.standard_port)
        } else {
            None
        }
    }

    async fn prepare_storage_for_update(&self) -> AppResult<()> {
        let storage = self.config.storage().clone();
        run_blocking(
            |error| AppError::Storage(format!("Storage prep worker failed: {error}")),
            move || {
                storage.ensure_writable()?;
                storage.ensure_layout()
            },
        )
        .await
    }
}

fn emit_component_stage<F>(on_progress: &F, component: ManagedComponentId, stage: ComponentUpdateStage)
where
    F: Fn(ComponentProgressEvent),
{
    on_progress(ComponentProgressEvent {
        component,
        stage,
        downloaded_bytes: 0,
        total_bytes: None,
    });
}

async fn remove_file_best_effort(path: &Path) {
    let owned = path.to_path_buf();
    if let Err(err) = tokio::task::spawn_blocking(move || {
        if let Err(err) = std::fs::remove_file(&owned) {
            if err.kind() != std::io::ErrorKind::NotFound {
                warn!("Could not remove temporary artifact '{}': {err}", owned.display());
            }
        }
    })
    .await
    {
        warn!("Temporary artifact cleanup worker failed: {err}");
    }
}
