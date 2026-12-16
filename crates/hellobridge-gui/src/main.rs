#![windows_subsystem = "windows"]

mod ble_pair;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use eframe::egui::{self, Color32, FontFamily, FontId, RichText, Rounding, Stroke, TextStyle, Vec2};
use hellobridge_proto::{
    compute_password_proof_b64, derive_pair_key_and_sas, encrypt_credential,
    generate_static_keypair, random_bytes_32, wrap_unlock_key_for_pairing, CredentialPayload,
    EncryptedCredential, PairedDevice, PairingQrPayload, PipeRequest, PipeResponse,
    ProximityLockConfig, WireMessage, DEFAULT_NET_PORT, PIPE_NAME,
};
use qrcode::QrCode;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::ClientOptions;
use tokio::net::TcpListener;
use x25519_dalek::PublicKey;
use zeroize::Zeroize;

const CONFIG_PATH: &str = r"C:\ProgramData\HelloBridge\config.json";
const BG_LIGHT: Color32 = Color32::from_rgb(248, 250, 252);    // #F8FAFC
const CARD_BG: Color32 = Color32::from_rgb(255, 255, 255);     // #FFFFFF
const CARD_BORDER: Color32 = Color32::from_rgb(226, 232, 240); // #E2E8F0
const ACCENT_BLUE: Color32 = Color32::from_rgb(37, 99, 235);   // #2563EB
const ACCENT_CYAN: Color32 = Color32::from_rgb(2, 132, 199);   // #0284C7
const TEXT_PRIMARY: Color32 = Color32::from_rgb(15, 23, 42);   // #0F172A
const TEXT_MUTED: Color32 = Color32::from_rgb(100, 116, 139);  // #64748B
const EMERALD: Color32 = Color32::from_rgb(5, 150, 105);       // #059669
const AMBER: Color32 = Color32::from_rgb(217, 119, 6);         // #D97706
const ROSE: Color32 = Color32::from_rgb(225, 29, 72);          // #E11D48

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct ConfigFile {
    pc_name: String,
    port: u16,
    encrypted_credential: Option<EncryptedCredential>,
    paired_devices: Vec<PairedDevice>,
    #[serde(default)]
    preferred_device_id: Option<String>,
    #[serde(default)]
    proximity_lock: ProximityLockConfig,
}

fn load_cfg() -> ConfigFile {
    let p = PathBuf::from(CONFIG_PATH);
    if p.exists() {
        if let Ok(raw) = std::fs::read_to_string(&p) {
            if let Ok(cfg) = serde_json::from_str(&raw) {
                return cfg;
            }
        }
    }
    ConfigFile {
        pc_name: std::env::var("COMPUTERNAME").unwrap_or_else(|_| "WindowsPC".into()),
        port: DEFAULT_NET_PORT,
        encrypted_credential: None,
        paired_devices: Vec::new(),
        preferred_device_id: None,
        proximity_lock: ProximityLockConfig::default(),
    }
}

fn save_cfg(cfg: &ConfigFile) -> anyhow::Result<()> {
    let p = PathBuf::from(CONFIG_PATH);
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(p, serde_json::to_string_pretty(cfg)?)?;
    Ok(())
}

async fn notify_service_pairing_pause(paused: bool) {
    if let Ok(client) = ClientOptions::new().open(PIPE_NAME) {
        let (reader, mut writer) = tokio::io::split(client);
        let mut lines = BufReader::new(reader).lines();
        let req = PipeRequest::SetPairingBlePause { paused };
        if let Ok(mut b) = serde_json::to_vec(&req) {
            b.push(b'\n');
            if writer.write_all(&b).await.is_ok() {
                let _ = lines.next_line().await;
            }
        }
    }
}

fn detect_local_ips() -> Vec<String> {
    let mut ips = Vec::new();
    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for iface in ifaces {
            if let std::net::IpAddr::V4(v4) = iface.ip() {
                let octets = v4.octets();
                // Skip loopback (127.x), APIPA (169.254.x), and Clash/proxy TUN fake-ip (198.18-19.x)
                if v4.is_loopback()
                    || (octets[0] == 169 && octets[1] == 254)
                    || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
                {
                    continue;
                }
                let s = v4.to_string();
                if !ips.contains(&s) {
                    ips.push(s);
                }
            }
        }
    }
    // Prioritize Windows Mobile Hotspot (192.168.137.1) and private LAN IPs first
    ips.sort_by_key(|ip| {
        if ip == "192.168.137.1" {
            0
        } else if ip.starts_with("192.168.") {
            1
        } else if ip.starts_with("10.") {
            2
        } else {
            3
        }
    });
    if ips.is_empty() {
        ips.push("127.0.0.1".into());
    }
    ips
}

struct PendingPairApproval {
    device_name: String,
    device_id: String,
    channel: String,
    sas_code: String,
    decision_tx: Option<tokio::sync::oneshot::Sender<bool>>,
}

struct SharedUiState {
    status_msg: String,
    status_is_error: bool,
    status_is_success: bool,
    qr_json: Option<String>,
    qr_expires_at: Option<Instant>,
    paired_sas: Option<String>,
    pending_approval: Option<PendingPairApproval>,
    config: ConfigFile,
    unlock_status: String,
    unlock_ok: Option<bool>,
    proximity_status_msg: String,
    proximity_status_code: String,
}

struct HelloBridgeApp {
    rt: tokio::runtime::Runtime,
    shared: Arc<Mutex<SharedUiState>>,
    domain: String,
    username: String,
    password: String,
    qr_texture: Option<(String, egui::TextureHandle)>,
    pair_cancel: Option<tokio::sync::watch::Sender<bool>>,
}

impl HelloBridgeApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        install_chinese_fonts(&cc.egui_ctx);
        apply_fluent_theme(&cc.egui_ctx);
        let cfg = load_cfg();
        let username = std::env::var("USERNAME").unwrap_or_default();
        let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
        let shared = Arc::new(Mutex::new(SharedUiState {
            status_msg: "请填写当前 Windows 登录密码，点击下方按钮生成一次性配对二维码。".into(),
            status_is_error: false,
            status_is_success: false,
            qr_json: None,
            qr_expires_at: None,
            paired_sas: None,
            pending_approval: None,
            config: cfg,
            unlock_status: String::new(),
            unlock_ok: None,
            proximity_status_msg: "正在连接后台服务...".into(),
            proximity_status_code: "disabled".into(),
        }));

        // Background 1.5s poll for live BLE Proximity RSSI status
        let shared_poll = shared.clone();
        rt.spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(1500)).await;
                if let Ok(client) = ClientOptions::new().open(PIPE_NAME) {
                    let (reader, mut writer) = tokio::io::split(client);
                    let mut lines = BufReader::new(reader).lines();
                    if let Ok(mut b) = serde_json::to_vec(&PipeRequest::GetProximityStatus) {
                        b.push(b'\n');
                        if writer.write_all(&b).await.is_ok() {
                            if let Ok(Some(line)) = lines.next_line().await {
                                if let Ok(resp) = serde_json::from_str::<PipeResponse>(&line) {
                                    if let Ok(mut st) = shared_poll.lock() {
                                        st.proximity_status_code = resp.status;
                                        st.proximity_status_msg = resp.message;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });

        Self {
            rt,
            shared,
            domain: ".".into(),
            username,
            password: String::new(),
            qr_texture: None,
            pair_cancel: None,
        }
    }

    fn start_one_time_qr_pairing(&mut self) {
        if self.username.trim().is_empty() || self.password.is_empty() {
            if let Ok(mut st) = self.shared.lock() {
                st.status_msg = "请先填写 Windows 用户名和登录密码。".into();
                st.status_is_error = true;
                st.status_is_success = false;
            }
            return;
        }

        if let Some(tx) = self.pair_cancel.take() {
            let _ = tx.send(true);
        }

        let mut k_unlock = random_bytes_32();
        let cred = CredentialPayload {
            domain: self.domain.trim().to_string(),
            username: self.username.trim().to_string(),
            password: self.password.clone(),
        };
        let enc = match encrypt_credential(&k_unlock, &cred) {
            Ok(e) => e,
            Err(e) => {
                k_unlock.zeroize();
                if let Ok(mut st) = self.shared.lock() {
                    st.status_msg = format!("加密凭据失败：{e}");
                    st.status_is_error = true;
                    st.status_is_success = false;
                }
                return;
            }
        };

        let mut cfg = load_cfg();
        cfg.encrypted_credential = Some(enc.clone());
        if let Err(e) = save_cfg(&cfg) {
            k_unlock.zeroize();
            if let Ok(mut st) = self.shared.lock() {
                st.status_msg = format!("保存配置失败（请确认程序目录权限）：{e}");
                st.status_is_error = true;
                st.status_is_success = false;
            }
            return;
        }

        let (sk_pc, pk_pc) = generate_static_keypair();
        let token: u32 = rand::thread_rng().gen_range(100000..999999);
        let pairing_token = token.to_string();
        let host_ips = detect_local_ips();
        let pair_port: u16 = 47833;

        let pc_ble_addr = ble_pair::get_local_ble_mac();
        let qr = PairingQrPayload {
            version: 1,
            pc_name: cfg.pc_name.clone(),
            host_ips,
            port: pair_port,
            pc_ephemeral_pk_b64: B64.encode(pk_pc.as_bytes()),
            pairing_token: pairing_token.clone(),
            pc_ble_addr: pc_ble_addr.clone(),
        };
        let qr_json = serde_json::to_string(&qr).unwrap_or_default();

        let pc_name_for_ble = cfg.pc_name.clone();
        {
            let mut st = self.shared.lock().unwrap();
            st.config = cfg;
            st.qr_json = Some(qr_json);
            st.qr_expires_at = Some(Instant::now() + Duration::from_secs(120));
            st.paired_sas = None;
            st.status_is_error = false;
            st.status_is_success = false;
            st.status_msg = format!(
                "请使用手机端 HelloBridge 扫描下方二维码（120 秒内有效 | 蓝牙 MAC: {}）",
                pc_ble_addr.as_deref().unwrap_or("未检测到")
            );
        }
        self.qr_texture = None;

        let (cancel_tx, mut cancel_rx) = tokio::sync::watch::channel(false);
        self.pair_cancel = Some(cancel_tx);

        let mut expected_password = self.password.clone();
        let shared = self.shared.clone();
        self.rt.spawn(async move {
            let listener = match TcpListener::bind(("0.0.0.0", pair_port)).await {
                Ok(l) => l,
                Err(e) => {
                    k_unlock.zeroize();
                    if let Ok(mut st) = shared.lock() {
                        st.status_msg = format!("监听配对端口 {pair_port} 失败：{e}");
                        st.status_is_error = true;
                        st.qr_json = None;
                    }
                    return;
                }
            };

            // Pause HelloBridgeService's background BLE Control advertisement so our Pairing
            // BLE GATT service has exclusive use of the Windows Bluetooth adapter's 31-byte adv slot!
            notify_service_pairing_pause(true).await;
            tokio::time::sleep(Duration::from_millis(120)).await;

            let (ble_req_tx, mut ble_req_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
            let ble_server = match ble_pair::BleGattPairServer::start(&pc_name_for_ble, ble_req_tx) {
                Ok(srv) => Some(srv),
                Err(e) => {
                    if let Ok(mut st) = shared.lock() {
                        st.status_msg = format!("二维码已生成（注意：BLE 广播启动失败: {e}，仅局域网可用）");
                    }
                    None
                }
            };

            let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
            loop {
                tokio::select! {
                    _ = cancel_rx.changed() => {
                        break;
                    }
                    _ = tokio::time::sleep_until(deadline) => {
                        if let Ok(mut st) = shared.lock() {
                            st.qr_json = None;
                            st.qr_expires_at = None;
                            st.status_is_error = true;
                            st.status_msg = "一次性二维码已过期，请点击按钮重新生成。".into();
                        }
                        break;
                    }
                    Some(ble_line) = ble_req_rx.recv() => {
                        if let Ok(WireMessage::PairRequest {
                            pairing_token: req_token,
                            device_id,
                            device_name,
                            phone_ephemeral_pk_b64,
                            password_proof_b64,
                        }) = serde_json::from_str::<WireMessage>(&ble_line) {
                            if req_token != pairing_token {
                                let err = WireMessage::PairResponse {
                                    accepted: false,
                                    sas_code: String::new(),
                                    wrapped_unlock_key_nonce_b64: String::new(),
                                    wrapped_unlock_key_ct_b64: String::new(),
                                    error: Some("一次性配对码无效或已过期".into()),
                                };
                                if let (Some(srv), Ok(out)) = (&ble_server, serde_json::to_vec(&err)) {
                                    srv.set_response(out);
                                }
                                continue;
                            }
                            if let Ok(ph_pk_bytes) = B64.decode(&phone_ephemeral_pk_b64) {
                                if ph_pk_bytes.len() == 32 {
                                    let mut ph_pk_arr = [0u8; 32];
                                    ph_pk_arr.copy_from_slice(&ph_pk_bytes);
                                    let ph_pk = PublicKey::from(ph_pk_arr);
                                    let shared_sec = sk_pc.diffie_hellman(&ph_pk);
                                    let (pair_key, sas_code) = derive_pair_key_and_sas(shared_sec.as_bytes(), &pairing_token);
                                    let expected_proof = compute_password_proof_b64(&pair_key, &expected_password);
                                    if password_proof_b64.as_deref() != Some(expected_proof.as_str()) {
                                        let reject = WireMessage::PairResponse {
                                            accepted: false,
                                            sas_code: String::new(),
                                            wrapped_unlock_key_nonce_b64: String::new(),
                                            wrapped_unlock_key_ct_b64: String::new(),
                                            error: Some("电脑开机密码校验失败，拒绝配对！".into()),
                                        };
                                        if let (Some(srv), Ok(out)) = (&ble_server, serde_json::to_vec(&reject)) {
                                            srv.set_response(out);
                                        }
                                        if let Ok(mut st) = shared.lock() {
                                            st.status_is_error = true;
                                            st.status_is_success = false;
                                            st.status_msg = format!("拦截到设备「{device_name}」的错误密码配对尝试！");
                                        }
                                        continue;
                                    }

                                    // Ask PC user to confirm device info before releasing K_unlock!
                                    let (dec_tx, dec_rx) = tokio::sync::oneshot::channel::<bool>();
                                    if let Ok(mut st) = shared.lock() {
                                        st.pending_approval = Some(PendingPairApproval {
                                            device_name: device_name.clone(),
                                            device_id: device_id.clone(),
                                            channel: "纯蓝牙 BLE GATT".into(),
                                            sas_code: sas_code.clone(),
                                            decision_tx: Some(dec_tx),
                                        });
                                        st.status_msg = format!("收到设备「{device_name}」的扫码请求，请在弹窗中确认...");
                                    }

                                    let approved = tokio::time::timeout(Duration::from_secs(45), dec_rx)
                                        .await
                                        .ok()
                                        .and_then(|r| r.ok())
                                        .unwrap_or(false);

                                    if !approved {
                                        let reject = WireMessage::PairResponse {
                                            accepted: false,
                                            sas_code: String::new(),
                                            wrapped_unlock_key_nonce_b64: String::new(),
                                            wrapped_unlock_key_ct_b64: String::new(),
                                            error: Some("电脑端用户已取消此次配对".into()),
                                        };
                                        if let (Some(srv), Ok(out)) = (&ble_server, serde_json::to_vec(&reject)) {
                                            srv.set_response(out);
                                        }
                                        if let Ok(mut st) = shared.lock() {
                                            st.pending_approval = None;
                                            st.qr_json = None;
                                            st.qr_expires_at = None;
                                            st.status_is_error = true;
                                            st.status_is_success = false;
                                            st.status_msg = format!("已取消设备「{device_name}」的配对请求，本次二维码已作废。");
                                        }
                                        tokio::time::sleep(Duration::from_secs(2)).await;
                                        break;
                                    }

                                    if let Ok((w_nonce, w_ct)) = wrap_unlock_key_for_pairing(&pair_key, &k_unlock) {
                                        let resp = WireMessage::PairResponse {
                                            accepted: true,
                                            sas_code: sas_code.clone(),
                                            wrapped_unlock_key_nonce_b64: w_nonce,
                                            wrapped_unlock_key_ct_b64: w_ct,
                                            error: None,
                                        };
                                        if let (Some(srv), Ok(out)) = (&ble_server, serde_json::to_vec(&resp)) {
                                            srv.set_response(out);
                                        }
                                        let mut cfg = load_cfg();
                                        cfg.paired_devices.retain(|d| d.device_id != device_id && d.device_name != device_name);
                                        cfg.paired_devices.push(PairedDevice {
                                            device_id: device_id.clone(),
                                            device_name: device_name.clone(),
                                            pair_key_b64: B64.encode(pair_key),
                                            last_ip: None,
                                            ble_addr: Some("BLE-GATT".into()),
                                            encrypted_credential: Some(enc.clone()),
                                        });
                                        if cfg.preferred_device_id.is_none() {
                                            cfg.preferred_device_id = cfg.paired_devices.first().map(|d| d.device_id.clone());
                                        }
                                        let _ = save_cfg(&cfg);
                                        if let Ok(mut st) = shared.lock() {
                                            st.config = cfg;
                                            st.pending_approval = None;
                                            st.qr_json = None;
                                            st.qr_expires_at = None;
                                            st.paired_sas = Some(sas_code.clone());
                                            st.status_is_error = false;
                                            st.status_is_success = true;
                                            st.status_msg = format!("纯蓝牙 BLE 配对成功！已绑定 {device_name}，安全校验码 SAS：{sas_code}");
                                        }
                                        tokio::time::sleep(Duration::from_secs(4)).await;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    accept_res = listener.accept() => {
                        let Ok((stream, addr)) = accept_res else { continue; };
                        let peer_ip = addr.ip().to_string();
                        let (reader, mut writer) = stream.into_split();
                        let mut lines = BufReader::new(reader).lines();
                        if let Ok(Some(line)) = lines.next_line().await {
                            if let Ok(WireMessage::PairRequest {
                                pairing_token: req_token,
                                device_id,
                                device_name,
                                phone_ephemeral_pk_b64,
                                password_proof_b64,
                            }) = serde_json::from_str::<WireMessage>(&line) {
                                if req_token != pairing_token {
                                    let err = WireMessage::PairResponse {
                                        accepted: false,
                                        sas_code: String::new(),
                                        wrapped_unlock_key_nonce_b64: String::new(),
                                        wrapped_unlock_key_ct_b64: String::new(),
                                        error: Some("一次性配对码无效或已过期".into()),
                                    };
                                    if let Ok(mut out) = serde_json::to_vec(&err) {
                                        out.push(b'\n');
                                        let _ = writer.write_all(&out).await;
                                    }
                                    continue;
                                }

                                if let Ok(ph_pk_bytes) = B64.decode(&phone_ephemeral_pk_b64) {
                                    if ph_pk_bytes.len() == 32 {
                                        let mut ph_pk_arr = [0u8; 32];
                                        ph_pk_arr.copy_from_slice(&ph_pk_bytes);
                                        let ph_pk = PublicKey::from(ph_pk_arr);
                                        let shared_sec = sk_pc.diffie_hellman(&ph_pk);
                                        let (pair_key, sas_code) = derive_pair_key_and_sas(shared_sec.as_bytes(), &pairing_token);
                                        let expected_proof = compute_password_proof_b64(&pair_key, &expected_password);
                                        if password_proof_b64.as_deref() != Some(expected_proof.as_str()) {
                                            let reject = WireMessage::PairResponse {
                                                accepted: false,
                                                sas_code: String::new(),
                                                wrapped_unlock_key_nonce_b64: String::new(),
                                                wrapped_unlock_key_ct_b64: String::new(),
                                                error: Some("电脑开机密码校验失败，拒绝配对！".into()),
                                            };
                                            if let Ok(mut out) = serde_json::to_vec(&reject) {
                                                out.push(b'\n');
                                                let _ = writer.write_all(&out).await;
                                            }
                                            if let Ok(mut st) = shared.lock() {
                                                st.status_is_error = true;
                                                st.status_is_success = false;
                                                st.status_msg = format!("拦截到设备「{device_name}」的错误密码配对尝试！");
                                            }
                                            continue;
                                        }

                                        // Ask PC user to confirm device info before releasing K_unlock!
                                        let (dec_tx, dec_rx) = tokio::sync::oneshot::channel::<bool>();
                                        if let Ok(mut st) = shared.lock() {
                                            st.pending_approval = Some(PendingPairApproval {
                                                device_name: device_name.clone(),
                                                device_id: device_id.clone(),
                                                channel: format!("局域网 ({peer_ip})"),
                                                sas_code: sas_code.clone(),
                                                decision_tx: Some(dec_tx),
                                            });
                                            st.status_msg = format!("收到设备「{device_name}」的扫码请求，请在弹窗中确认...");
                                        }

                                        let approved = tokio::time::timeout(Duration::from_secs(45), dec_rx)
                                            .await
                                            .ok()
                                            .and_then(|r| r.ok())
                                            .unwrap_or(false);

                                        if !approved {
                                            let reject = WireMessage::PairResponse {
                                                accepted: false,
                                                sas_code: String::new(),
                                                wrapped_unlock_key_nonce_b64: String::new(),
                                                wrapped_unlock_key_ct_b64: String::new(),
                                                error: Some("电脑端用户已取消此次配对".into()),
                                            };
                                            if let Ok(mut out) = serde_json::to_vec(&reject) {
                                                out.push(b'\n');
                                                let _ = writer.write_all(&out).await;
                                            }
                                            if let Ok(mut st) = shared.lock() {
                                                st.pending_approval = None;
                                                st.qr_json = None;
                                                st.qr_expires_at = None;
                                                st.status_is_error = true;
                                                st.status_is_success = false;
                                                st.status_msg = format!("已取消设备「{device_name}」的配对请求，本次二维码已作废。");
                                            }
                                            break;
                                        }

                                        if let Ok((w_nonce, w_ct)) = wrap_unlock_key_for_pairing(&pair_key, &k_unlock) {
                                            let resp = WireMessage::PairResponse {
                                                accepted: true,
                                                sas_code: sas_code.clone(),
                                                wrapped_unlock_key_nonce_b64: w_nonce,
                                                wrapped_unlock_key_ct_b64: w_ct,
                                                error: None,
                                            };
                                            if let Ok(mut out) = serde_json::to_vec(&resp) {
                                                out.push(b'\n');
                                                let _ = writer.write_all(&out).await;
                                            }
                                            let mut cfg = load_cfg();
                                            cfg.paired_devices.retain(|d| d.device_id != device_id && d.device_name != device_name);
                                            cfg.paired_devices.push(PairedDevice {
                                                device_id: device_id.clone(),
                                                device_name: device_name.clone(),
                                                pair_key_b64: B64.encode(pair_key),
                                                last_ip: Some(peer_ip.clone()),
                                                ble_addr: None,
                                                encrypted_credential: Some(enc.clone()),
                                            });
                                            if cfg.preferred_device_id.is_none() {
                                                cfg.preferred_device_id = cfg.paired_devices.first().map(|d| d.device_id.clone());
                                            }
                                            let _ = save_cfg(&cfg);
                                            if let Ok(mut st) = shared.lock() {
                                                st.config = cfg;
                                                st.pending_approval = None;
                                                st.qr_json = None;
                                                st.qr_expires_at = None;
                                                st.paired_sas = Some(sas_code.clone());
                                                st.status_is_error = false;
                                                st.status_is_success = true;
                                                st.status_msg = format!("配对成功！已绑定 {device_name}（{peer_ip}），安全校验码 SAS：{sas_code}");
                                            }
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            drop(ble_server);
            notify_service_pairing_pause(false).await;
            k_unlock.zeroize();
            expected_password.zeroize();
        });
    }

    fn test_unlock(&self) {
        let shared = self.shared.clone();
        if let Ok(mut st) = shared.lock() {
            st.unlock_status = "正在发送唤醒信号，请在手机上完成刷脸或指纹验证...".into();
            st.unlock_ok = None;
        }
        self.rt.spawn(async move {
            let client = match ClientOptions::new().open(PIPE_NAME) {
                Ok(c) => c,
                Err(e) => {
                    if let Ok(mut st) = shared.lock() {
                        st.unlock_status = format!("无法连接系统服务 HelloBridgeService：{e}");
                        st.unlock_ok = Some(false);
                    }
                    return;
                }
            };
            let (reader, mut writer) = tokio::io::split(client);
            let mut lines = BufReader::new(reader).lines();
            let session_id = format!("gui-test-{}", rand::thread_rng().gen::<u32>());
            let start = PipeRequest::StartUnlockSession {
                session_id: session_id.clone(),
                timeout_ms: 30000,
            };
            if let Ok(mut b) = serde_json::to_vec(&start) {
                b.push(b'\n');
                let _ = writer.write_all(&b).await;
            }
            if let Ok(Some(line)) = lines.next_line().await {
                if let Ok(resp) = serde_json::from_str::<PipeResponse>(&line) {
                    if resp.status != "waiting" {
                        if let Ok(mut st) = shared.lock() {
                            st.unlock_status = format!("{}：{}", resp.status, resp.message);
                            st.unlock_ok = Some(false);
                        }
                        return;
                    }
                }
            }

            for _ in 0..75 {
                tokio::time::sleep(Duration::from_millis(400)).await;
                let poll = PipeRequest::PollUnlockResult {
                    session_id: session_id.clone(),
                };
                if let Ok(mut b) = serde_json::to_vec(&poll) {
                    b.push(b'\n');
                    if writer.write_all(&b).await.is_err() {
                        break;
                    }
                }
                if let Ok(Some(line)) = lines.next_line().await {
                    if let Ok(resp) = serde_json::from_str::<PipeResponse>(&line) {
                        if resp.status == "waiting" {
                            continue;
                        }
                        if let Ok(mut st) = shared.lock() {
                            if resp.status == "unlocked" {
                                st.unlock_status = format!(
                                    "验证通过！手机 TEE 已安全解封账号 {}（密码长度 {} 位）",
                                    resp.username.unwrap_or_default(),
                                    resp.password.map(|p| p.len()).unwrap_or(0)
                                );
                                st.unlock_ok = Some(true);
                            } else {
                                st.unlock_status = format!("验证未通过：{}", resp.message);
                                st.unlock_ok = Some(false);
                            }
                        }
                        return;
                    }
                }
            }
            if let Ok(mut st) = shared.lock() {
                st.unlock_status = "等待手机生物识别验证超时。".into();
                st.unlock_ok = Some(false);
            }
        });
    }
}

fn card_frame() -> egui::Frame {
    egui::Frame::none()
        .fill(CARD_BG)
        .stroke(Stroke::new(1.0_f32, CARD_BORDER))
        .rounding(Rounding::same(14.0))
        .inner_margin(egui::Margin::same(18.0))
}

fn badge(ui: &mut egui::Ui, text: &str, color: Color32) {
    let bg = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 22);
    egui::Frame::none()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 90)))
        .rounding(Rounding::same(99.0))
        .inner_margin(egui::Margin::symmetric(10.0, 3.0))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(color).size(12.0).strong());
        });
}

impl eframe::App for HelloBridgeApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        ctx.request_repaint_after(Duration::from_millis(250));

        let (status_msg, status_err, status_ok, qr_json, qr_expires_at, cfg, unlock_status, unlock_ok) = {
            let st = self.shared.lock().unwrap();
            (
                st.status_msg.clone(),
                st.status_is_error,
                st.status_is_success,
                st.qr_json.clone(),
                st.qr_expires_at,
                st.config.clone(),
                st.unlock_status.clone(),
                st.unlock_ok,
            )
        };

        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(BG_LIGHT).inner_margin(egui::Margin::same(22.0)))
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    // Header
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new("HelloBridge")
                                    .size(24.0)
                                    .strong()
                                    .color(TEXT_PRIMARY),
                            );
                            ui.label(
                                RichText::new("跨端无感生物识别开机解锁 · X25519 + Android TEE 零信任架构")
                                    .size(12.5)
                                    .color(TEXT_MUTED),
                            );
                        });
                    });

                    ui.add_space(14.0);

                    // Card 1: Status Overview
                    card_frame().show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("系统与设备状态").size(15.5).strong().color(TEXT_PRIMARY));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.button("刷新").clicked() {
                                    if let Ok(mut st) = self.shared.lock() {
                                        st.config = load_cfg();
                                    }
                                }
                            });
                        });
                        ui.add_space(8.0);
                        ui.horizontal_wrapped(|ui| {
                            badge(ui, &format!("主机: {}", cfg.pc_name), ACCENT_CYAN);
                            if cfg.encrypted_credential.is_some() {
                                badge(ui, "凭据已加密托管", EMERALD);
                            } else {
                                badge(ui, "未录入凭据", AMBER);
                            }
                            badge(
                                ui,
                                &format!("已绑定手机: {} 台", cfg.paired_devices.len()),
                                if cfg.paired_devices.is_empty() { AMBER } else { EMERALD },
                            );
                        });

                        if !cfg.paired_devices.is_empty() {
                            ui.add_space(10.0);
                            let effective_pref = cfg
                                .preferred_device_id
                                .clone()
                                .filter(|id| cfg.paired_devices.iter().any(|d| &d.device_id == id))
                                .or_else(|| cfg.paired_devices.first().map(|d| d.device_id.clone()));

                            let mut set_pref_id: Option<String> = None;
                            let mut remove_id: Option<String> = None;

                            for d in &cfg.paired_devices {
                                let is_pref = effective_pref.as_deref() == Some(d.device_id.as_str());
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new("●")
                                            .color(if is_pref { EMERALD } else { TEXT_MUTED })
                                            .size(10.0),
                                    );
                                    ui.label(RichText::new(&d.device_name).color(TEXT_PRIMARY).strong());
                                    ui.label(
                                        RichText::new(format!(
                                            "({})",
                                            d.last_ip.as_deref().unwrap_or("纯蓝牙 BLE")
                                        ))
                                        .color(TEXT_MUTED)
                                        .size(12.0),
                                    );
                                    if is_pref {
                                        badge(ui, "优先验证", EMERALD);
                                    } else if ui.small_button("设为优先").clicked() {
                                        set_pref_id = Some(d.device_id.clone());
                                    }
                                    if ui.small_button("移除").clicked() {
                                        remove_id = Some(d.device_id.clone());
                                    }
                                });
                            }

                            if let Some(new_pref) = set_pref_id {
                                let mut fresh = load_cfg();
                                fresh.preferred_device_id = Some(new_pref);
                                let _ = save_cfg(&fresh);
                                if let Ok(mut st) = self.shared.lock() {
                                    st.config = fresh;
                                }
                            }
                            if let Some(rm_id) = remove_id {
                                let mut fresh = load_cfg();
                                fresh.paired_devices.retain(|d| d.device_id != rm_id);
                                if fresh.preferred_device_id.as_deref() == Some(rm_id.as_str()) {
                                    fresh.preferred_device_id = fresh.paired_devices.first().map(|d| d.device_id.clone());
                                }
                                let _ = save_cfg(&fresh);
                                if let Ok(mut st) = self.shared.lock() {
                                    st.config = fresh;
                                }
                            }
                        }
                    });

                    ui.add_space(14.0);

                    // Card 2: Enrollment & One-time QR Pairing
                    card_frame().show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(RichText::new("第一步 · 扫码配对手机（一次性二维码）").size(15.5).strong().color(TEXT_PRIMARY));
                        ui.label(
                            RichText::new("密码仅用随机密钥加密保存，解密密钥只存放在手机安全芯片 (TEE) 中。")
                                .size(12.0)
                                .color(TEXT_MUTED),
                        );
                        ui.add_space(10.0);

                        egui::Grid::new("cred_grid")
                            .num_columns(2)
                            .spacing([12.0, 10.0])
                            .show(ui, |ui| {
                                ui.label(RichText::new("登录域（本地填 .）").color(TEXT_MUTED));
                                ui.add_sized([260.0, 28.0], egui::TextEdit::singleline(&mut self.domain));
                                ui.end_row();

                                ui.label(RichText::new("Windows 用户名").color(TEXT_MUTED));
                                ui.add_sized([260.0, 28.0], egui::TextEdit::singleline(&mut self.username));
                                ui.end_row();

                                ui.label(RichText::new("账户登录密码").color(TEXT_MUTED));
                                ui.add_sized(
                                    [260.0, 28.0],
                                    egui::TextEdit::singleline(&mut self.password)
                                        .password(true)
                                        .hint_text("填微软账号密码或本地密码（非PIN码）"),
                                );
                                ui.end_row();
                            });

                        ui.add_space(4.0);
                        ui.label(
                            RichText::new("说明：微软账号请填写「微软账户登录密码」，本地账号请填写「本地开机密码」；请勿填写 4~6 位 Windows Hello PIN 码。")
                                .size(12.0)
                                .color(AMBER),
                        );

                        ui.add_space(12.0);
                        let primary_btn = egui::Button::new(
                            RichText::new("生成一次性配对二维码").size(14.5).strong().color(Color32::WHITE),
                        )
                        .fill(ACCENT_BLUE)
                        .rounding(Rounding::same(8.0))
                        .min_size(Vec2::new(220.0, 38.0));

                        if ui.add(primary_btn).clicked() {
                            self.start_one_time_qr_pairing();
                        }

                        ui.add_space(8.0);
                        let msg_color = if status_err {
                            ROSE
                        } else if status_ok {
                            EMERALD
                        } else {
                            TEXT_MUTED
                        };
                        ui.label(RichText::new(&status_msg).color(msg_color).size(13.0));

                        if let Some(json_str) = qr_json {
                            ui.add_space(10.0);
                            if let Some(exp) = qr_expires_at {
                                let rem = exp.saturating_duration_since(Instant::now()).as_secs();
                                let frac = (rem as f32 / 120.0).clamp(0.0, 1.0);
                                ui.add(
                                    egui::ProgressBar::new(frac)
                                        .text(format!("一次性二维码剩余有效时间：{rem} 秒"))
                                        .fill(ACCENT_BLUE),
                                );
                            }

                            let need_rebuild = match &self.qr_texture {
                                Some((prev, _)) => prev != &json_str,
                                None => true,
                            };
                            if need_rebuild {
                                if let Ok(code) = QrCode::new(json_str.as_bytes()) {
                                    let img = render_qr_color_image(&code, 5, 3);
                                    let tex = ctx.load_texture("pairing_qr", img, egui::TextureOptions::NEAREST);
                                    self.qr_texture = Some((json_str.clone(), tex));
                                }
                            }
                            if let Some((_, tex)) = &self.qr_texture {
                                ui.add_space(10.0);
                                ui.vertical_centered(|ui| {
                                    egui::Frame::none()
                                        .fill(Color32::WHITE)
                                        .rounding(Rounding::same(12.0))
                                        .inner_margin(egui::Margin::same(12.0))
                                        .show(ui, |ui| {
                                            ui.image((tex.id(), tex.size_vec2()));
                                        });
                                    ui.add_space(6.0);
                                    ui.label(
                                        RichText::new("请在私密的情况下扫码，防止二维码泄漏")
                                            .size(12.0)
                                            .color(AMBER),
                                    );
                                });
                            }
                        }
                    });

                    ui.add_space(14.0);

                    // Card 3: Verification & Diagnostics
                    card_frame().show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(RichText::new("第二步 · 联调验证与锁屏测试").size(15.5).strong().color(TEXT_PRIMARY));
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            let test_btn = egui::Button::new(
                                RichText::new("测试唤醒手机刷脸解锁").size(13.5).strong().color(Color32::WHITE),
                            )
                            .fill(EMERALD)
                            .rounding(Rounding::same(10.0))
                            .min_size(Vec2::new(190.0, 36.0));
                            if ui.add(test_btn).clicked() {
                                self.test_unlock();
                            }

                            let credui_btn = egui::Button::new(
                                RichText::new("预览 Windows 登录瓷贴").size(13.5).color(TEXT_PRIMARY),
                            )
                            .fill(Color32::from_rgb(241, 245, 249))
                            .stroke(Stroke::new(1.0_f32, CARD_BORDER))
                            .rounding(Rounding::same(10.0))
                            .min_size(Vec2::new(170.0, 36.0));
                            if ui.add(credui_btn).clicked() {
                                let ps_inline = r#"Add-Type -TypeDefinition 'using System;using System.Runtime.InteropServices;public class C{[StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]public struct I{public int s;public IntPtr h;public string m;public string c;public IntPtr b;}[DllImport("credui.dll",CharSet=CharSet.Unicode)]public static extern uint CredUIPromptForWindowsCredentials(ref I i,uint e,ref uint p,IntPtr ib,uint isz,out IntPtr ob,out uint osz,ref bool sv,uint f);[DllImport("ole32.dll")]public static extern void CoTaskMemFree(IntPtr p);public static void S(){var i=new I{s=Marshal.SizeOf(typeof(I)),c="HelloBridge",m="Select HelloBridge tile to test biometric unlock"};uint p=0,os=0;IntPtr ob;bool sv=false;CredUIPromptForWindowsCredentials(ref i,0,ref p,IntPtr.Zero,0,out ob,out os,ref sv,0);if(ob!=IntPtr.Zero)CoTaskMemFree(ob);}}';[C]::S()"#;
                                let _ = std::process::Command::new("powershell.exe")
                                    .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", ps_inline])
                                    .spawn();
                            }
                        });

                        if !unlock_status.is_empty() {
                            ui.add_space(8.0);
                            let col = match unlock_ok {
                                Some(true) => EMERALD,
                                Some(false) => ROSE,
                                None => ACCENT_CYAN,
                            };
                            ui.label(RichText::new(&unlock_status).color(col).size(13.0));
                        }
                    });

                    ui.add_space(14.0);

                    // Card 4: BLE Proximity Auto-Lock
                    card_frame().show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        let (mut prox_cfg, prox_msg, prox_code) = {
                            let st = self.shared.lock().unwrap();
                            (
                                st.config.proximity_lock.clone(),
                                st.proximity_status_msg.clone(),
                                st.proximity_status_code.clone(),
                            )
                        };
                        let mut changed = false;

                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("第三步 · 离席自动锁屏（BLE 距离感应）")
                                    .size(15.5)
                                    .strong()
                                    .color(TEXT_PRIMARY),
                            );
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.checkbox(&mut prox_cfg.enabled, "启用自动锁屏").changed() {
                                    changed = true;
                                }
                            });
                        });
                        ui.label(
                            RichText::new("需在手机端同步开启「离席自动锁屏广播」。先检测到手机在附近后，离开超出距离持续达到延迟时间即自动锁屏。")
                                .size(12.0)
                                .color(TEXT_MUTED),
                        );
                        ui.add_space(8.0);

                        ui.horizontal(|ui| {
                            ui.label(RichText::new("判定模式：").color(TEXT_MUTED).size(13.0));
                            for (label, rssi) in [
                                ("仅蓝牙断开 (推荐)", -127_i16),
                                ("近 (~2-3m)", -70_i16),
                                ("中 (~4-6m)", -80_i16),
                                ("远 (~7-10m)", -88_i16),
                            ] {
                                let selected = prox_cfg.rssi_threshold == rssi;
                                let btn = egui::Button::new(
                                    RichText::new(label)
                                        .size(12.5)
                                        .color(if selected { Color32::WHITE } else { TEXT_PRIMARY }),
                                )
                                .fill(if selected { ACCENT_BLUE } else { Color32::from_rgb(241, 245, 249) })
                                .rounding(Rounding::same(8.0));
                                if ui.add(btn).clicked() && !selected {
                                    prox_cfg.rssi_threshold = rssi;
                                    changed = true;
                                }
                            }
                        });

                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("离开延迟：").color(TEXT_MUTED).size(13.0));
                            for secs in [10_u64, 15_u64, 30_u64] {
                                let selected = prox_cfg.away_timeout_secs == secs;
                                let btn = egui::Button::new(
                                    RichText::new(format!("{secs} 秒"))
                                        .size(12.5)
                                        .color(if selected { Color32::WHITE } else { TEXT_PRIMARY }),
                                )
                                .fill(if selected { ACCENT_BLUE } else { Color32::from_rgb(241, 245, 249) })
                                .rounding(Rounding::same(8.0));
                                if ui.add(btn).clicked() && !selected {
                                    prox_cfg.away_timeout_secs = secs;
                                    changed = true;
                                }
                            }
                        });

                        if changed {
                            let mut fresh = load_cfg();
                            fresh.proximity_lock = prox_cfg;
                            let _ = save_cfg(&fresh);
                            if let Ok(mut st) = self.shared.lock() {
                                st.config = fresh;
                            }
                        }

                        ui.add_space(8.0);
                        let pcol = match prox_code.as_str() {
                            "armed_near" => EMERALD,
                            "away_counting" => AMBER,
                            "waiting_near" => ACCENT_CYAN,
                            _ => TEXT_MUTED,
                        };
                        ui.label(RichText::new(&prox_msg).color(pcol).size(13.0));
                    });
                });
            });

        // Modal confirmation dialog when a phone scans the QR code
        let pending_info = {
            let st = self.shared.lock().unwrap();
            st.pending_approval.as_ref().map(|p| {
                (
                    p.device_name.clone(),
                    p.device_id.clone(),
                    p.channel.clone(),
                    p.sas_code.clone(),
                )
            })
        };

        if let Some((dev_name, dev_id, channel, sas_code)) = pending_info {
            let mut decision: Option<bool> = None;
            egui::Window::new("确认配对设备")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                .frame(
                    egui::Frame::window(&ctx.style())
                        .fill(CARD_BG)
                        .stroke(Stroke::new(1.5_f32, ACCENT_CYAN))
                        .rounding(Rounding::same(14.0))
                        .inner_margin(egui::Margin::same(18.0)),
                )
                .show(ctx, |ui| {
                    ui.set_min_width(340.0);
                    ui.label(
                        RichText::new("检测到手机扫码请求，请核对是否为本人设备：")
                            .size(14.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.add_space(10.0);
                    ui.label(RichText::new(format!("设备名称：{dev_name}")).color(ACCENT_CYAN).strong());
                    ui.label(RichText::new(format!("设备标识：{dev_id}")).color(TEXT_MUTED).size(12.5));
                    ui.label(RichText::new(format!("连接通道：{channel}")).color(TEXT_MUTED).size(12.5));
                    ui.label(RichText::new(format!("安全校验码 SAS：{sas_code}")).color(EMERALD).strong());
                    ui.add_space(14.0);
                    ui.horizontal(|ui| {
                        let ok_btn = egui::Button::new(
                            RichText::new("确定配对").color(Color32::WHITE).strong(),
                        )
                        .fill(EMERALD)
                        .rounding(Rounding::same(8.0))
                        .min_size(Vec2::new(130.0, 34.0));
                        if ui.add(ok_btn).clicked() {
                            decision = Some(true);
                        }

                        let cancel_btn = egui::Button::new(
                            RichText::new("取消").color(Color32::WHITE).strong(),
                        )
                        .fill(ROSE)
                        .rounding(Rounding::same(8.0))
                        .min_size(Vec2::new(100.0, 34.0));
                        if ui.add(cancel_btn).clicked() {
                            decision = Some(false);
                        }
                    });
                });

            if let Some(ans) = decision {
                if let Ok(mut st) = self.shared.lock() {
                    if let Some(mut p) = st.pending_approval.take() {
                        if let Some(tx) = p.decision_tx.take() {
                            let _ = tx.send(ans);
                        }
                    }
                }
            }
        }
    }
}

fn render_qr_color_image(code: &QrCode, scale: usize, quiet: usize) -> egui::ColorImage {
    let w = code.width();
    let total = (w + quiet * 2) * scale;
    let mut pixels = vec![Color32::WHITE; total * total];
    for y in 0..w {
        for x in 0..w {
            if code[(x, y)] == qrcode::Color::Dark {
                let px0 = (x + quiet) * scale;
                let py0 = (y + quiet) * scale;
                for dy in 0..scale {
                    for dx in 0..scale {
                        pixels[(py0 + dy) * total + (px0 + dx)] = Color32::BLACK;
                    }
                }
            }
        }
    }
    egui::ColorImage {
        size: [total, total],
        pixels,
    }
}

fn install_chinese_fonts(ctx: &egui::Context) {
    // Prefer single-face TTF/OTF Chinese fonts so ab_glyph loads them cleanly on Windows.
    let candidates = [
        r"C:\Windows\Fonts\Deng.ttf",
        r"C:\Windows\Fonts\Noto Sans SC (TrueType).otf",
        r"C:\Windows\Fonts\simhei.ttf",
        r"C:\Windows\Fonts\simkai.ttf",
    ];
    for path in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            let mut fonts = egui::FontDefinitions::default();
            fonts.font_data.insert(
                "cjk".to_owned(),
                egui::FontData::from_owned(bytes),
            );
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .insert(0, "cjk".to_owned());
            fonts
                .families
                .entry(FontFamily::Monospace)
                .or_default()
                .push("cjk".to_owned());
            ctx.set_fonts(fonts);
            break;
        }
    }
}

fn apply_fluent_theme(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();
    style.visuals = egui::Visuals::light();
    style.visuals.panel_fill = BG_LIGHT;
    style.visuals.window_fill = CARD_BG;
    style.visuals.extreme_bg_color = Color32::from_rgb(241, 245, 249);
    style.visuals.widgets.inactive.bg_fill = Color32::from_rgb(241, 245, 249);
    style.visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, CARD_BORDER);
    style.visuals.widgets.inactive.rounding = Rounding::same(8.0);
    style.visuals.widgets.hovered.bg_fill = Color32::from_rgb(226, 232, 240);
    style.visuals.widgets.hovered.rounding = Rounding::same(8.0);
    style.visuals.widgets.active.rounding = Rounding::same(8.0);
    style.spacing.item_spacing = Vec2::new(8.0, 8.0);
    style.text_styles.insert(TextStyle::Body, FontId::new(14.0, FontFamily::Proportional));
    style.text_styles.insert(TextStyle::Button, FontId::new(14.0, FontFamily::Proportional));
    ctx.set_style(style);
}

fn generate_window_icon() -> egui::IconData {
    let w = 64u32;
    let h = 64u32;
    let mut rgba = vec![0u8; (w * h * 4) as usize];
    for y in 0..h {
        for x in 0..w {
            let fx = x as f32 / (w - 1) as f32;
            let fy = y as f32 / (h - 1) as f32;
            // Rounded square mask
            let r = 14.0_f32;
            let dx = (r - x as f32).max(0.0).max((x as f32) - (w as f32 - 1.0 - r));
            let dy = (r - y as f32).max(0.0).max((y as f32) - (h as f32 - 1.0 - r));
            if dx * dx + dy * dy > r * r {
                continue;
            }
            let t = (fx + fy) * 0.5;
            let cr = (37.0 * (1.0 - t) + 6.0 * t) as u8;
            let cg = (99.0 * (1.0 - t) + 182.0 * t) as u8;
            let cb = (235.0 * (1.0 - t) + 212.0 * t) as u8;
            let idx = ((y * w + x) * 4) as usize;
            rgba[idx] = cr;
            rgba[idx + 1] = cg;
            rgba[idx + 2] = cb;
            rgba[idx + 3] = 255;

            // Simple white Hello eyes + smile in center
            let ex1 = x as f32 - 24.0;
            let ey = y as f32 - 27.0;
            let ex2 = x as f32 - 40.0;
            let scx = x as f32 - 32.0;
            let scy = y as f32 - 31.0;
            let dist_smile = (scx * scx + scy * scy).sqrt();
            let is_eye = (ex1 * ex1 + ey * ey <= 9.0) || (ex2 * ex2 + ey * ey <= 9.0);
            let is_smile = scy > 4.0 && dist_smile >= 9.0 && dist_smile <= 12.5 && scx.abs() <= 11.0;
            if is_eye || is_smile {
                rgba[idx] = 255;
                rgba[idx + 1] = 255;
                rgba[idx + 2] = 255;
            }
        }
    }
    egui::IconData { rgba, width: w, height: h }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([560.0, 760.0])
            .with_min_inner_size([500.0, 620.0])
            .with_icon(std::sync::Arc::new(generate_window_icon())),
        ..Default::default()
    };
    eframe::run_native(
        "HelloBridge · 跨端刷脸开机控制台",
        options,
        Box::new(|cc| Ok(Box::new(HelloBridgeApp::new(cc)))),
    )
}
