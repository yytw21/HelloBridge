use anyhow::Result;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use hellobridge_proto::{compute_presence_tag, BLE_PRESENCE_COMPANY_ID, BLE_PRESENCE_MAGIC};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::{info, warn};
use windows::{
    Devices::Bluetooth::Advertisement::{
        BluetoothLEAdvertisementReceivedEventArgs, BluetoothLEAdvertisementWatcher,
        BluetoothLEScanningMode,
    },
    Foundation::TypedEventHandler,
    Storage::Streams::DataReader,
};

use crate::config::ServiceConfig;

#[derive(Debug, Clone)]
pub struct ProximitySnapshot {
    pub enabled: bool,
    pub armed_near: bool,
    pub rssi_dbm: Option<i16>,
    pub device_name: Option<String>,
    pub away_elapsed_secs: Option<u64>,
    pub away_timeout_secs: u64,
    pub rssi_threshold: i16,
}

struct ProximityInner {
    /// Expected 8-byte presence tags -> device_name
    allowed_tags: HashMap<[u8; 8], String>,
    enabled: bool,
    rssi_threshold: i16,
    away_timeout_secs: u64,
    ema_rssi: Option<f32>,
    last_seen: Option<Instant>,
    last_device_name: Option<String>,
    armed_near: bool,
    away_since: Option<Instant>,
    last_lock_triggered: Option<Instant>,
}

pub struct ProximityMonitor {
    inner: Arc<Mutex<ProximityInner>>,
    watcher: Option<BluetoothLEAdvertisementWatcher>,
}

impl ProximityMonitor {
    pub fn start(cfg: &ServiceConfig) -> Self {
        let inner = Arc::new(Mutex::new(ProximityInner {
            allowed_tags: build_allowed_tags(cfg),
            enabled: cfg.proximity_lock.enabled,
            rssi_threshold: cfg.proximity_lock.rssi_threshold,
            away_timeout_secs: cfg.proximity_lock.away_timeout_secs.max(5),
            ema_rssi: None,
            last_seen: None,
            last_device_name: None,
            armed_near: false,
            away_since: None,
            last_lock_triggered: None,
        }));

        let watcher = match start_ble_watcher(inner.clone()) {
            Ok(w) => {
                info!("BLE Proximity Auto-Lock watcher started");
                Some(w)
            }
            Err(e) => {
                warn!("BLE Proximity watcher failed to start: {e:?}");
                None
            }
        };

        Self { inner, watcher }
    }

    pub fn sync_config(&self, cfg: &ServiceConfig) {
        if let Ok(mut g) = self.inner.lock() {
            g.allowed_tags = build_allowed_tags(cfg);
            let was_enabled = g.enabled;
            g.enabled = cfg.proximity_lock.enabled;
            g.rssi_threshold = cfg.proximity_lock.rssi_threshold;
            g.away_timeout_secs = cfg.proximity_lock.away_timeout_secs.max(5);
            if !g.enabled || !was_enabled {
                g.away_since = None;
                if !g.enabled {
                    g.armed_near = false;
                }
            }
        }
    }

    /// Evaluates whether the PC should auto-lock right now. Call every ~1 second.
    pub fn tick_should_lock(&self, has_active_unlock_session: bool) -> bool {
        let Ok(mut g) = self.inner.lock() else {
            return false;
        };
        if !g.enabled || has_active_unlock_session {
            g.away_since = None;
            return false;
        }

        let now = Instant::now();
        if let Some(last_lock) = g.last_lock_triggered {
            if now.duration_since(last_lock) < Duration::from_secs(20) {
                return false;
            }
        }

        let signal_lost = g
            .last_seen
            .map(|t| now.duration_since(t) > Duration::from_secs(6))
            .unwrap_or(true);

        if signal_lost {
            g.ema_rssi = None;
        }

        // When rssi_threshold <= -120, operate in Disconnect-Only mode:
        // ANY received BLE beacon counts as present, preventing false locks from RSSI jitter.
        let is_near = if g.rssi_threshold <= -120 {
            !signal_lost
        } else {
            !signal_lost
                && g.ema_rssi
                    .map(|r| r >= g.rssi_threshold as f32)
                    .unwrap_or(false)
        };

        if is_near {
            if !g.armed_near {
                info!(
                    "Proximity Auto-Lock armed (phone nearby, rssi={:?} dBm >= {} dBm)",
                    g.ema_rssi.map(|v| v.round() as i16),
                    g.rssi_threshold
                );
            }
            g.armed_near = true;
            g.away_since = None;
            return false;
        }

        // Only auto-lock if we previously confirmed the phone was nearby!
        if !g.armed_near {
            return false;
        }

        let away_start = *g.away_since.get_or_insert(now);
        if now.duration_since(away_start) >= Duration::from_secs(g.away_timeout_secs) {
            info!(
                "Proximity Auto-Lock triggered! Phone away for {}s (rssi={:?}, threshold={})",
                g.away_timeout_secs,
                g.ema_rssi.map(|v| v.round() as i16),
                g.rssi_threshold
            );
            g.armed_near = false;
            g.away_since = None;
            g.last_lock_triggered = Some(now);
            return true;
        }

        false
    }

    pub fn snapshot(&self) -> ProximitySnapshot {
        let Ok(g) = self.inner.lock() else {
            return ProximitySnapshot {
                enabled: false,
                armed_near: false,
                rssi_dbm: None,
                device_name: None,
                away_elapsed_secs: None,
                away_timeout_secs: 15,
                rssi_threshold: -80,
            };
        };
        let now = Instant::now();
        let fresh = g
            .last_seen
            .map(|t| now.duration_since(t) <= Duration::from_secs(6))
            .unwrap_or(false);
        ProximitySnapshot {
            enabled: g.enabled,
            armed_near: g.armed_near,
            rssi_dbm: if fresh {
                g.ema_rssi.map(|v| v.round() as i16)
            } else {
                None
            },
            device_name: if fresh {
                g.last_device_name.clone()
            } else {
                None
            },
            away_elapsed_secs: g.away_since.map(|t| now.duration_since(t).as_secs()),
            away_timeout_secs: g.away_timeout_secs,
            rssi_threshold: g.rssi_threshold,
        }
    }
}

impl Drop for ProximityMonitor {
    fn drop(&mut self) {
        if let Some(w) = &self.watcher {
            let _ = w.Stop();
        }
    }
}

fn build_allowed_tags(cfg: &ServiceConfig) -> HashMap<[u8; 8], String> {
    let mut map = HashMap::new();
    // If a preferred device is selected, monitor that device; otherwise monitor all paired devices
    let target_list: Vec<_> = if let Some(pref) = &cfg.preferred_device_id {
        let m: Vec<_> = cfg
            .paired_devices
            .iter()
            .filter(|d| &d.device_id == pref)
            .collect();
        if m.is_empty() {
            cfg.paired_devices.iter().collect()
        } else {
            m
        }
    } else {
        cfg.paired_devices.iter().collect()
    };

    for dev in target_list {
        if let Ok(bytes) = B64.decode(&dev.pair_key_b64) {
            if bytes.len() == 32 {
                let mut key = [0u8; 32];
                key.copy_from_slice(&bytes);
                let tag = compute_presence_tag(&key);
                map.insert(tag, dev.device_name.clone());
            }
        }
    }
    map
}

fn start_ble_watcher(inner: Arc<Mutex<ProximityInner>>) -> Result<BluetoothLEAdvertisementWatcher> {
    let watcher = BluetoothLEAdvertisementWatcher::new()?;
    watcher.SetScanningMode(BluetoothLEScanningMode::Passive)?;

    watcher.Received(&TypedEventHandler::<
        BluetoothLEAdvertisementWatcher,
        BluetoothLEAdvertisementReceivedEventArgs,
    >::new(move |_sender, args| {
        let Some(args) = args else { return Ok(()); };
        let Ok(adv) = args.Advertisement() else { return Ok(()); };
        let Ok(mfg_list) = adv.ManufacturerData() else { return Ok(()); };
        let Ok(count) = mfg_list.Size() else { return Ok(()); };
        if count == 0 {
            return Ok(());
        }

        let rssi = args.RawSignalStrengthInDBm().unwrap_or(-127);
        for i in 0..count {
            let Ok(mfg) = mfg_list.GetAt(i) else { continue; };
            if mfg.CompanyId().unwrap_or(0) != BLE_PRESENCE_COMPANY_ID {
                continue;
            }
            let Ok(buf) = mfg.Data() else { continue; };
            let len = buf.Length().unwrap_or(0) as usize;
            if len < 12 {
                continue;
            }
            let Ok(reader) = DataReader::FromBuffer(&buf) else { continue; };
            let mut bytes = vec![0u8; len];
            if reader.ReadBytes(&mut bytes).is_err() {
                continue;
            }
            if &bytes[..4] != BLE_PRESENCE_MAGIC {
                continue;
            }
            let mut tag = [0u8; 8];
            tag.copy_from_slice(&bytes[4..12]);

            if let Ok(mut g) = inner.lock() {
                if let Some(dev_name) = g.allowed_tags.get(&tag).cloned() {
                    let prev = g.ema_rssi.unwrap_or(rssi as f32);
                    g.ema_rssi = Some(0.35 * (rssi as f32) + 0.65 * prev);
                    g.last_seen = Some(Instant::now());
                    g.last_device_name = Some(dev_name);
                }
            }
        }
        Ok(())
    }))?;

    watcher.Start()?;
    Ok(watcher)
}
