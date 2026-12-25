//! Safe RAII wrapper over the Windows Firewall COM API (`INetFwPolicy2` / `INetFwRules`).
//! Preserves drop ordering so COM interfaces release before `CoUninitialize` runs.

use std::ffi::c_void;

use tracing::warn;
use windows::core::{Interface, BSTR, VARIANT};
use windows::Win32::Foundation::{RPC_E_CHANGED_MODE, S_FALSE, S_OK, VARIANT_TRUE};
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, INetFwRule, INetFwRule3, INetFwRules, NetFwPolicy2, NetFwRule, NET_FW_ACTION, NET_FW_ACTION_ALLOW,
    NET_FW_ACTION_BLOCK, NET_FW_IP_PROTOCOL_ANY, NET_FW_PROFILE2_ALL, NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE,
    NET_FW_PROFILE2_PUBLIC, NET_FW_RULE_DIRECTION, NET_FW_RULE_DIR_IN,
};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED,
};
use windows::Win32::System::Ole::{SafeArrayCreateVector, SafeArrayDestroy, SafeArrayPutElement};
use windows::Win32::System::Variant::{VT_ARRAY, VT_VARIANT};

use crate::error::{ServiceError, ServiceResult};

use super::firewall_rules::find_firewall_rules_with_prefix;

const HRESULT_FILE_NOT_FOUND: u32 = 0x8007_0002;
const HRESULT_NOT_FOUND: u32 = 0x8007_0490;

/// In-process Windows Firewall COM session (`INetFwPolicy2` / `INetFwRules`).
/// Field order is load-bearing: `rules` and `_policy` MUST drop (`Release()`)
/// BEFORE `_com` calls `CoUninitialize()`.
pub(crate) struct FwComSession {
    rules: INetFwRules,
    _policy: INetFwPolicy2,
    _com: ComGuard,
}

impl FwComSession {
    pub(crate) fn open() -> ServiceResult<Self> {
        let com = ComGuard::init()?;
        // SAFETY: COM is initialized on this thread via `com`.
        let policy: INetFwPolicy2 = unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) }
            .map_err(|e| ServiceError::Firewall(format!("CoCreateInstance(NetFwPolicy2) failed: {e}")))?;
        // SAFETY: `policy` is a valid `INetFwPolicy2` interface on this thread.
        let rules = unsafe { policy.Rules() }
            .map_err(|e| ServiceError::Firewall(format!("INetFwPolicy2::Rules() failed: {e}")))?;
        Ok(Self {
            rules,
            _policy: policy,
            _com: com,
        })
    }

    pub(super) fn remove_rule(&self, rule_name: &str) -> bool {
        let name_bstr = BSTR::from(rule_name);
        // SAFETY: `self.rules` is a valid COM interface and `name_bstr` is a valid `BSTR`.
        match unsafe { self.rules.Remove(&name_bstr) } {
            Ok(()) => true,
            Err(e) => {
                let code = e.code().0 as u32;
                if code != HRESULT_FILE_NOT_FOUND && code != HRESULT_NOT_FOUND {
                    warn!("INetFwRules::Remove('{rule_name}') failed: {e}");
                }
                false
            }
        }
    }

    pub(super) fn remove_all_by_exact_name(&self, rule_name: &str) {
        let count = find_firewall_rules_with_prefix(rule_name)
            .into_iter()
            .filter(|n| n == rule_name)
            .count();
        for _ in 0..count.max(1) {
            let _ = self.remove_rule(rule_name);
        }
    }

    pub(super) fn add_program_allow_rule(
        &self,
        rule_name: &str,
        program_path: &str,
        protocol: i32,
        remote_ranges: &str,
    ) -> ServiceResult<()> {
        let spec = FwRuleSpec {
            name: rule_name,
            protocol,
            direction: NET_FW_RULE_DIR_IN,
            action: NET_FW_ACTION_ALLOW,
            program_path: Some(program_path),
            package_sid: None,
            remote_ranges: Some(remote_ranges),
            interface_alias: None,
        };
        self.add_rule(&spec)
    }

    pub(super) fn add_program_interface_inbound_block_rule(
        &self,
        rule_name: &str,
        program_path: &str,
        alias: &str,
    ) -> ServiceResult<()> {
        let spec = FwRuleSpec {
            name: rule_name,
            protocol: NET_FW_IP_PROTOCOL_ANY.0,
            direction: NET_FW_RULE_DIR_IN,
            action: NET_FW_ACTION_BLOCK,
            program_path: Some(program_path),
            package_sid: None,
            remote_ranges: None,
            interface_alias: Some(alias),
        };
        self.add_rule(&spec)
    }

    pub(super) fn add_program_kill_switch_block_rule(
        &self,
        rule_name: &str,
        program_path: &str,
        direction: NET_FW_RULE_DIRECTION,
        remote_ranges: &str,
    ) -> ServiceResult<()> {
        let spec = FwRuleSpec {
            name: rule_name,
            protocol: NET_FW_IP_PROTOCOL_ANY.0,
            direction,
            action: NET_FW_ACTION_BLOCK,
            program_path: Some(program_path),
            package_sid: None,
            remote_ranges: Some(remote_ranges),
            interface_alias: None,
        };
        self.add_rule(&spec)
    }

    pub(super) fn add_msix_kill_switch_block_rule(
        &self,
        rule_name: &str,
        package_sid: &str,
        direction: NET_FW_RULE_DIRECTION,
        remote_ranges: &str,
    ) -> ServiceResult<()> {
        let spec = FwRuleSpec {
            name: rule_name,
            protocol: NET_FW_IP_PROTOCOL_ANY.0,
            direction,
            action: NET_FW_ACTION_BLOCK,
            program_path: None,
            package_sid: Some(package_sid),
            remote_ranges: Some(remote_ranges),
            interface_alias: None,
        };
        self.add_rule(&spec)
    }

    pub(super) fn add_interface_inbound_block_rule(&self, rule_name: &str, alias: &str) -> ServiceResult<()> {
        let spec = FwRuleSpec {
            name: rule_name,
            protocol: NET_FW_IP_PROTOCOL_ANY.0,
            direction: NET_FW_RULE_DIR_IN,
            action: NET_FW_ACTION_BLOCK,
            program_path: None,
            package_sid: None,
            remote_ranges: None,
            interface_alias: Some(alias),
        };
        self.add_rule(&spec)
    }

    fn add_rule(&self, spec: &FwRuleSpec<'_>) -> ServiceResult<()> {
        // SAFETY: COM is initialized via `self._com`.
        let rule: INetFwRule = unsafe { CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER) }
            .map_err(|e| ServiceError::Firewall(format!("CoCreateInstance(NetFwRule) failed: {e}")))?;
        let name_bstr = BSTR::from(spec.name);
        let iface_var = spec.interface_alias.map(build_single_interface_variant).transpose()?;

        let result = (|| -> ServiceResult<()> {
            // SAFETY: `rule`, `self.rules`, and all `BSTR`/`VARIANT` arguments are valid on this thread.
            unsafe {
                rule.SetName(&name_bstr)
                    .map_err(|e| ServiceError::Firewall(format!("INetFwRule::SetName('{}') failed: {e}", spec.name)))?;
                if let Some(program_path) = spec.program_path {
                    let app_bstr = BSTR::from(program_path);
                    rule.SetApplicationName(&app_bstr).map_err(|e| {
                        ServiceError::Firewall(format!("INetFwRule::SetApplicationName('{program_path}') failed: {e}"))
                    })?;
                }
                if let Some(package_sid) = spec.package_sid {
                    let rule3: INetFwRule3 = rule.cast::<INetFwRule3>().map_err(|e| {
                        ServiceError::Firewall(format!("INetFwRule::cast::<INetFwRule3>() failed: {e}"))
                    })?;
                    let sid_bstr = BSTR::from(package_sid);
                    rule3.SetLocalAppPackageId(&sid_bstr).map_err(|e| {
                        ServiceError::Firewall(format!(
                            "INetFwRule3::SetLocalAppPackageId('{package_sid}') failed: {e}"
                        ))
                    })?;
                }
                rule.SetProtocol(spec.protocol)
                    .map_err(|e| ServiceError::Firewall(format!("INetFwRule::SetProtocol failed: {e}")))?;
                rule.SetDirection(spec.direction)
                    .map_err(|e| ServiceError::Firewall(format!("INetFwRule::SetDirection failed: {e}")))?;
                rule.SetAction(spec.action)
                    .map_err(|e| ServiceError::Firewall(format!("INetFwRule::SetAction failed: {e}")))?;
                if let Some(remote_ranges) = spec.remote_ranges {
                    let remote_bstr = BSTR::from(remote_ranges);
                    rule.SetRemoteAddresses(&remote_bstr)
                        .map_err(|e| ServiceError::Firewall(format!("INetFwRule::SetRemoteAddresses failed: {e}")))?;
                }
                if let Some(ref var) = iface_var {
                    rule.SetInterfaces(var)
                        .map_err(|e| ServiceError::Firewall(format!("INetFwRule::SetInterfaces failed: {e}")))?;
                }
                rule.SetProfiles(NET_FW_PROFILE2_ALL.0)
                    .map_err(|e| ServiceError::Firewall(format!("INetFwRule::SetProfiles failed: {e}")))?;
                rule.SetEnabled(VARIANT_TRUE)
                    .map_err(|e| ServiceError::Firewall(format!("INetFwRule::SetEnabled failed: {e}")))?;
                self.rules
                    .Add(&rule)
                    .map_err(|e| ServiceError::Firewall(format!("INetFwRules::Add('{}') failed: {e}", spec.name)))?;
            }
            Ok(())
        })();

        drop(iface_var);
        result
    }

    /// Validates a `RemoteAddresses` string against an in-memory `NetFwRule` COM object without
    /// mutating Windows Defender Firewall rules.
    #[cfg(test)]
    pub(crate) fn validate_remote_addresses(&self, remote_ranges: &str) -> ServiceResult<()> {
        // SAFETY: COM is initialized via `self._com`.
        let rule: INetFwRule = unsafe { CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER) }
            .map_err(|e| ServiceError::Firewall(format!("CoCreateInstance(NetFwRule) failed: {e}")))?;
        let remote_bstr = BSTR::from(remote_ranges);
        // SAFETY: `rule` and `remote_bstr` are valid on this COM thread; rule is never added.
        unsafe { rule.SetRemoteAddresses(&remote_bstr) }.map_err(|e| {
            ServiceError::Firewall(format!("INetFwRule::SetRemoteAddresses('{remote_ranges}') failed: {e}"))
        })
    }
}

/// Checks via `INetFwPolicy2` whether Windows Defender Firewall is disabled on any active profile.
pub fn is_any_active_firewall_profile_disabled() -> bool {
    let Ok(session) = FwComSession::open() else {
        return false;
    };
    // SAFETY: `session._policy` is a valid `INetFwPolicy2` COM interface on this initialized thread.
    let Ok(current_mask) = (unsafe { session._policy.CurrentProfileTypes() }) else {
        return false;
    };
    for profile in [NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE, NET_FW_PROFILE2_PUBLIC] {
        if (current_mask & profile.0) == 0 {
            continue;
        }
        // SAFETY: `session._policy` is a valid `INetFwPolicy2` COM interface on this thread.
        if matches!(
            unsafe { session._policy.get_FirewallEnabled(profile) },
            Ok(enabled) if enabled != VARIANT_TRUE
        ) {
            return true;
        }
    }
    false
}

struct FwRuleSpec<'a> {
    name: &'a str,
    protocol: i32,
    direction: NET_FW_RULE_DIRECTION,
    action: NET_FW_ACTION,
    program_path: Option<&'a str>,
    package_sid: Option<&'a str>,
    remote_ranges: Option<&'a str>,
    interface_alias: Option<&'a str>,
}

/// RAII COM initialization guard (`CoUninitialize` only when `S_OK` or `S_FALSE`).
struct ComGuard {
    should_uninit: bool,
}

impl ComGuard {
    fn init() -> ServiceResult<Self> {
        // SAFETY: Initializing COM MTA apartment on current thread; paired with `Drop`.
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        if hr == S_OK || hr == S_FALSE {
            Ok(Self { should_uninit: true })
        } else if hr == RPC_E_CHANGED_MODE {
            Ok(Self { should_uninit: false })
        } else {
            Err(ServiceError::Firewall(format!(
                "CoInitializeEx failed: 0x{:08X}",
                hr.0 as u32
            )))
        }
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            // SAFETY: Balances `CoInitializeEx` after `FwComSession` COM interfaces drop.
            unsafe {
                CoUninitialize();
            }
        }
    }
}

fn build_single_interface_variant(alias: &str) -> ServiceResult<VARIANT> {
    // SAFETY: Creating a 1-element `SAFEARRAY` of `VARIANT` values on an initialized COM thread.
    let psa = unsafe { SafeArrayCreateVector(VT_VARIANT, 0, 1) };
    if psa.is_null() {
        return Err(ServiceError::Firewall(
            "SafeArrayCreateVector(VT_VARIANT) returned null".to_string(),
        ));
    }

    let elem_var = VARIANT::from(BSTR::from(alias));
    let index: i32 = 0;
    // SAFETY: `psa` is a valid 1-element `VT_VARIANT` SAFEARRAY and `elem_var` is valid.
    let put_res = unsafe { SafeArrayPutElement(psa, &index, (&elem_var as *const VARIANT).cast::<c_void>()) };
    drop(elem_var);
    if let Err(e) = put_res {
        // SAFETY: `psa` was not transferred to a `VARIANT`; destroy to prevent leak.
        let _ = unsafe { SafeArrayDestroy(psa) };
        return Err(ServiceError::Firewall(format!(
            "SafeArrayPutElement(interface='{alias}') failed: {e}"
        )));
    }

    let mut raw_array_var = *VARIANT::default().as_raw();
    raw_array_var.Anonymous.Anonymous.vt = VT_ARRAY.0 | VT_VARIANT.0;
    raw_array_var.Anonymous.Anonymous.Anonymous.parray = psa.cast();
    // SAFETY: `raw_array_var` uniquely owns `psa` with matching `VT_ARRAY | VT_VARIANT` tag.
    Ok(unsafe { VARIANT::from_raw(raw_array_var) })
}
