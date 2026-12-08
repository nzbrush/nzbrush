//! Build-time sanity checks (no code generation).

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let var = |k: &str| std::env::var(k).unwrap_or_default();
    // `.cargo/config.toml` passes `--cfg aes_armv8` so RustCrypto `aes` uses the ARMv8 AES
    // instructions (runtime-detected) for ZIP/7z decryption (RAR uses its own runtime-detected
    // ARMv8 backend). A `RUSTFLAGS` environment variable replaces config rustflags, silently
    // falling back to software AES for ZIP/7z.
    let aarch64 = var("CARGO_CFG_TARGET_ARCH") == "aarch64";
    let os = var("CARGO_CFG_TARGET_OS");
    if aarch64
        && (os == "macos" || os == "linux")
        && std::env::var_os("CARGO_CFG_AES_ARMV8").is_none()
    {
        println!(
            "cargo:warning=aes_armv8 cfg missing: ZIP/7z AES falls back to the software backend on aarch64. \
             Add `--cfg aes_armv8` to RUSTFLAGS (it overrides .cargo/config.toml)."
        );
    }
}
