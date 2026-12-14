use anyhow::{Context, Result};
use hellobridge_proto::{EncryptedCredential, PairedDevice, ProximityLockConfig, DEFAULT_NET_PORT};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceConfig {
    pub pc_name: String,
    pub port: u16,
    pub encrypted_credential: Option<EncryptedCredential>,
    pub paired_devices: Vec<PairedDevice>,
    #[serde(default)]
    pub preferred_device_id: Option<String>,
    #[serde(default)]
    pub proximity_lock: ProximityLockConfig,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        let pc_name = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "WindowsPC".into());
        Self {
            pc_name,
            port: DEFAULT_NET_PORT,
            encrypted_credential: None,
            paired_devices: Vec::new(),
            preferred_device_id: None,
            proximity_lock: ProximityLockConfig::default(),
        }
    }
}

pub fn default_config_path() -> PathBuf {
    PathBuf::from(r"C:\ProgramData\HelloBridge\config.json")
}

pub fn load_config(path: &Path) -> Result<ServiceConfig> {
    if !path.exists() {
        return Ok(ServiceConfig::default());
    }
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read config at {}", path.display()))?;
    let cfg: ServiceConfig = serde_json::from_str(&raw)?;
    Ok(cfg)
}

pub fn save_config(path: &Path, cfg: &ServiceConfig) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(cfg)?;
    std::fs::write(path, json)?;
    Ok(())
}
