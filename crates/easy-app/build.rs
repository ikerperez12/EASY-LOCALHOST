#![forbid(unsafe_code)]
#![deny(unused_must_use)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::error::Error;
use std::path::Path;
use std::process::ExitCode;

use embed_manifest::{embed_manifest, new_manifest};

fn configure_windows_resources() -> Result<(), Box<dyn Error>> {
    if std::env::var_os("CARGO_CFG_WINDOWS").is_none() {
        return Ok(());
    }

    // Embed PerMonitorV2 DPI awareness, Common-Controls v6, and asInvoker execution level.
    embed_manifest(new_manifest("EasyLocalhost.Desktop"))?;

    let pkg_version = std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "4.0.0".to_string());
    let icon_path = Path::new("../../assets/icon.ico");

    let mut res = winresource::WindowsResource::new();
    if icon_path.is_file() {
        res.set_icon("../../assets/icon.ico");
    }
    res.set("ProductName", "Easy Localhost")
        .set("FileDescription", "Easy Localhost")
        .set("ProductVersion", &pkg_version)
        .set("FileVersion", &pkg_version)
        .set("CompanyName", "Iker")
        .set("OriginalFilename", "EasyLocalhost.exe")
        .set("InternalName", "EasyLocalhost");
    res.compile_for("EasyLocalhost")?;

    Ok(())
}

fn main() -> ExitCode {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../../assets/icon.ico");

    match configure_windows_resources() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("failed to embed Windows manifest/resources: {err}");
            ExitCode::FAILURE
        }
    }
}
