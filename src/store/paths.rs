use std::path::PathBuf;

use directories::ProjectDirs;

use crate::APP_ID;

/// Set `RUSSSH_HOME` to keep all config, data and logs under one directory (for development and
/// tests) instead of the XDG locations.
fn override_dir() -> Option<PathBuf> {
    std::env::var_os("RUSSSH_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn project_dirs() -> Option<ProjectDirs> {
    ProjectDirs::from("", "", APP_ID)
}

fn fallback() -> PathBuf {
    std::env::temp_dir().join(APP_ID)
}

/// `~/.config/russsh`: hosts, keychain metadata and settings.
pub fn config_dir() -> PathBuf {
    if let Some(home) = override_dir() {
        return home.join("config");
    }
    project_dirs()
        .map(|d| d.config_dir().to_path_buf())
        .unwrap_or_else(|| fallback().join("config"))
}

/// `~/.local/share/russsh`: private keys and known hosts.
pub fn data_dir() -> PathBuf {
    if let Some(home) = override_dir() {
        return home.join("data");
    }
    project_dirs()
        .map(|d| d.data_dir().to_path_buf())
        .unwrap_or_else(|| fallback().join("data"))
}

/// `~/.local/share/russsh/keys`: one OpenSSH private key file per keychain entry.
pub fn keys_dir() -> PathBuf {
    data_dir().join("keys")
}

/// `~/.local/state/russsh/logs`
pub fn log_dir() -> PathBuf {
    if let Some(home) = override_dir() {
        return home.join("logs");
    }
    project_dirs()
        .map(|d| {
            d.state_dir()
                .unwrap_or_else(|| d.data_local_dir())
                .join("logs")
        })
        .unwrap_or_else(|| fallback().join("logs"))
}

/// The user's OpenSSH known_hosts file, consulted read-only so hosts trusted by `ssh` are trusted here.
pub fn openssh_known_hosts() -> Option<PathBuf> {
    std::env::home_dir()
        .map(|home| home.join(".ssh").join("known_hosts"))
        .filter(|path| path.exists())
}

/// `~/.ssh`, where OpenSSH keeps default identities.
pub fn ssh_dir() -> Option<PathBuf> {
    std::env::home_dir().map(|home| home.join(".ssh"))
}
