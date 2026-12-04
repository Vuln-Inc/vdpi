fn main() {
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os == "windows" && target_env == "msvc" {
        // Unit test harnesses (--lib) do not receive the Tauri .res manifest
        // automatically, yet tauri-plugin-dialog links TaskDialogIndirect from
        // comctl32.dll v6. Declare the Common-Controls v6 manifest dependency.
        println!(
            "cargo:rustc-link-arg=/MANIFESTDEPENDENCY:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'"
        );
    }

    if target_os == "windows" && cfg!(feature = "windows-portable-admin") {
        let windows = tauri_build::WindowsAttributes::new()
            .app_manifest(include_str!("windows-portable-admin.manifest"));
        tauri_build::try_build(tauri_build::Attributes::new().windows_attributes(windows))
            .expect("failed to build the Windows portable desktop");
    } else {
        tauri_build::build();
    }
}
