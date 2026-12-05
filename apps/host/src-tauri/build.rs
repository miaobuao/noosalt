fn main() {
    println!("cargo::rerun-if-env-changed=APP_UPDATE_REPOSITORY");
    println!("cargo::rerun-if-env-changed=APP_UPDATE_BASE_URL");
    println!("cargo::rerun-if-env-changed=APP_UPDATE_PUBKEY");
    if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() != Ok("wasm32") {
        tauri_build::build();
    }
}
