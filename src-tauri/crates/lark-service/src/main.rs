//! Entry point for `lark-service.exe` (Windows Service host, installer CLI, console mode,
//! and optional `--test-pipe` dry-run server under the `test-hooks` feature).

mod constants;
mod error;
mod hardening;
mod installer;
#[cfg(feature = "test-hooks")]
mod mock_pipe;
mod nrpt;
mod pipe_server;
mod proxifyre_manager;
mod recovery;
mod registry;
mod runtime;
mod scm_host;
mod secure_fs;
mod service_loop;
pub(crate) mod sync;
mod udp_offload;
mod watchers;
mod wfp;
mod win32_guards;

#[cfg(test)]
#[path = "../tests/unit/mod.rs"]
mod unit_tests;

use tracing::error;

#[cfg(feature = "test-hooks")]
use crate::constants::FLAG_TEST_PIPE;
use crate::constants::{
    FLAG_CALLER_EXE, FLAG_CALLER_SID, FLAG_CONSOLE, FLAG_INSTALL, FLAG_REPLACE_TARGET, FLAG_UNINSTALL,
};
use crate::error::{ServiceError, ServiceResult};
use crate::installer::{cmd_install, cmd_uninstall};

pub(crate) const SERVICE_VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() {
    init_logging();

    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        if let Err(e) = scm_host::start_dispatcher() {
            error!("{e}");
            std::process::exit(1);
        }
        return;
    }

    let result = match args[0].as_str() {
        FLAG_INSTALL => run_install_from_args(&args),
        FLAG_UNINSTALL => cmd_uninstall(),
        FLAG_CONSOLE => scm_host::cmd_console(),
        #[cfg(feature = "test-hooks")]
        FLAG_TEST_PIPE => mock_pipe::run_from_args(&args),
        other => {
            #[cfg(feature = "test-hooks")]
            let usage = "lark-service [--install --caller-sid <SID> --caller-exe <PATH> | --uninstall | --console | --test-pipe <NAME> --test-state <PATH>]";
            #[cfg(not(feature = "test-hooks"))]
            let usage = "lark-service [--install --caller-sid <SID> --caller-exe <PATH> | --uninstall | --console]";
            Err(ServiceError::Validation(format!(
                "Unknown argument '{other}'. Usage: {usage}"
            )))
        }
    };

    if let Err(e) = result {
        error!("{e}");
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
}

fn run_install_from_args(args: &[String]) -> ServiceResult<()> {
    let mut caller_sid: Option<String> = None;
    let mut caller_exe: Option<String> = None;
    let mut replace_target: Option<String> = None;
    let mut idx = 1usize;

    while idx < args.len() {
        let flag = args[idx].as_str();
        let Some(val) = args.get(idx + 1) else {
            return Err(ServiceError::Validation(match flag {
                FLAG_CALLER_SID | FLAG_CALLER_EXE | FLAG_REPLACE_TARGET => {
                    format!("Missing value for {flag}")
                }
                other => format!("Unknown {FLAG_INSTALL} option: '{other}'"),
            }));
        };
        match flag {
            FLAG_CALLER_SID => caller_sid = Some(val.clone()),
            FLAG_CALLER_EXE => caller_exe = Some(val.clone()),
            FLAG_REPLACE_TARGET => replace_target = Some(val.clone()),
            other => {
                return Err(ServiceError::Validation(format!(
                    "Unknown {FLAG_INSTALL} option: '{other}'"
                )));
            }
        }
        idx += 2;
    }

    cmd_install(caller_sid.as_deref(), caller_exe.as_deref(), replace_target.as_deref())
}

fn init_logging() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_ansi(false)
        .try_init();
}
