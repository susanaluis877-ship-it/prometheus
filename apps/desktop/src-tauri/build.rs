use std::env;
use std::fs;
use std::path::PathBuf;

fn stage_daemon_sidecar_if_needed() {
    let Ok(manifest_dir) = env::var("CARGO_MANIFEST_DIR") else {
        return;
    };
    let Ok(target_triple) = env::var("TARGET") else {
        return;
    };
    let profile = env::var("PROFILE").unwrap_or_else(|_| "debug".to_string());
    let exe_suffix = if target_triple.contains("windows") {
        ".exe"
    } else {
        ""
    };

    let manifest_path = PathBuf::from(&manifest_dir);
    let binaries_dir = manifest_path.join("binaries");
    let _ = fs::create_dir_all(&binaries_dir);

    let dest = binaries_dir.join(format!("prometheus-daemon-{}{}", target_triple, exe_suffix));

    // Prefer copying an already-built `prometheus-daemon` from workspace `target/` when available
    if let Some(workspace_root) = manifest_path.parent().and_then(|p| p.parent()) {
        let candidates = [
            workspace_root
                .join("target")
                .join(&target_triple)
                .join(&profile)
                .join(format!("prometheus-daemon{}", exe_suffix)),
            workspace_root
                .join("target")
                .join(&profile)
                .join(format!("prometheus-daemon{}", exe_suffix)),
            workspace_root
                .join("target")
                .join("release")
                .join(format!("prometheus-daemon{}", exe_suffix)),
            workspace_root
                .join("target")
                .join("debug")
                .join(format!("prometheus-daemon{}", exe_suffix)),
        ];

        // Only overwrite if `dest` is missing or empty placeholder (`prepare-sidecar.mjs` stages exact release binary for `tauri build`)
        let needs_seed = match fs::metadata(&dest) {
            Ok(meta) => meta.len() == 0,
            Err(_) => true,
        };

        if needs_seed {
            for candidate in &candidates {
                if candidate.exists() {
                    let _ = fs::copy(candidate, &dest);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o755));
                    }
                    break;
                }
            }
        }
    }

    // Ensure `tauri_build::build()` never fails on a clean `cargo check` / `cargo test` before `core-daemon` is compiled
    if !dest.exists() {
        let _ = fs::write(&dest, b"");
    }
}

fn main() {
    stage_daemon_sidecar_if_needed();
    tauri_build::build()
}
