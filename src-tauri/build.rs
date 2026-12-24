#[cfg(feature = "local-modules")]
#[path = "src/modules/local/build_hook.rs"]
mod local_build_hook;

fn main() {
    let attrs = tauri_build::Attributes::new();

    #[cfg(feature = "local-modules")]
    let attrs = {
        println!("cargo:rerun-if-changed=src/modules/local/build_hook.rs");
        local_build_hook::configure(attrs)
    };

    if let Err(err) = tauri_build::try_build(attrs) {
        panic!("failed to run tauri-build: {err}");
    }
}
