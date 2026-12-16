use crate::ble::BleGattUnlockServer;
use crate::config::{load_config, save_config, ServiceConfig};
use crate::proximity::ProximityMonitor;
use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use hellobridge_proto::{
    decrypt_credential, derive_unlock_session_key, generate_static_keypair, open_unlock_response,
    random_bytes_32, verify_lock_mac, CredentialPayload, PipeRequest, PipeResponse, WireMessage,
    PIPE_NAME,
};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Mutex;
use tracing::{error, info, warn};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

pub struct ActiveSession {
    pub session_id: String,
    pub challenge_nonce: [u8; 32],
    pub pc_eph_sk: StaticSecret,
    pub pc_eph_pk: PublicKey,
    pub status: SessionStatus,
}

pub enum SessionStatus {
    Waiting,
    Unlocked(CredentialPayload),
    Denied(String),
}

pub struct AppState {
    pub config_path: PathBuf,
    pub config: ServiceConfig,
    pub sessions: HashMap<String, ActiveSession>,
    pub ble: BleGattUnlockServer,
    pub proximity: Arc<ProximityMonitor>,
}

pub async fn run_service_loop(
    config_path: PathBuf,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let config = load_config(&config_path)?;
    let port = config.port;
    let proximity = Arc::new(ProximityMonitor::start(&config));
    let (ble_rx_tx, mut ble_rx_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let ble = BleGattUnlockServer::new(ble_rx_tx, config.pc_name.clone());
    let state = Arc::new(Mutex::new(AppState {
        config_path,
        config,
        sessions: HashMap::new(),
        ble,
        proximity: proximity.clone(),
    }));

    let state_prox = state.clone();
    let prox_task = tokio::spawn(async move {
        let mut tick_count: u64 = 0;
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            tick_count += 1;
            let should_lock = {
                let mut guard = state_prox.lock().await;
                if tick_count % 3 == 0 {
                    if let Ok(fresh) = load_config(&guard.config_path) {
                        guard.proximity.sync_config(&fresh);
                        guard.config = fresh;
                    }
                }
                let has_unlock = !guard.sessions.is_empty();
                guard.proximity.tick_should_lock(has_unlock)
            };
            if should_lock {
                if let Err(e) = lock_windows_workstation() {
                    warn!("Proximity auto-lock failed: {e}");
                }
            }
        }
    });

    let state_ble = state.clone();
    let ble_task = tokio::spawn(async move {
        while let Some(json_line) = ble_rx_rx.recv().await {
            if let Ok(msg) = serde_json::from_str::<WireMessage>(&json_line) {
                if let Err(e) = handle_wire_message(state_ble.clone(), msg, None, None).await {
                    warn!("BLE GATT message error: {e}");
                }
            } else {
                warn!("BLE GATT invalid JSON payload");
            }
        }
    });

    let tcp_listener = TcpListener::bind(("0.0.0.0", port)).await?;
    let udp_socket = Arc::new(UdpSocket::bind(("0.0.0.0", port)).await?);
    udp_socket.set_broadcast(true)?;
    info!("HelloBridge network listening on TCP/UDP port {port}");

    let state_tcp = state.clone();
    let tcp_task = tokio::spawn(async move {
        loop {
            match tcp_listener.accept().await {
                Ok((stream, addr)) => {
                    let st = state_tcp.clone();
                    tokio::spawn(async move {
                        if let Err(e) = handle_tcp_client(st, stream, addr.ip().to_string()).await {
                            warn!("TCP client {addr} error: {e}");
                        }
                    });
                }
                Err(e) => {
                    error!("TCP accept error: {e}");
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                }
            }
        }
    });

    let state_udp = state.clone();
    let udp_recv = udp_socket.clone();
    let udp_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 8192];
        loop {
            match udp_recv.recv_from(&mut buf).await {
                Ok((n, addr)) => {
                    let data = &buf[..n];
                    if let Ok(msg) = serde_json::from_slice::<WireMessage>(data) {
                        if let Err(e) =
                            handle_wire_message(state_udp.clone(), msg, Some(addr.ip().to_string()), None)
                                .await
                        {
                            warn!("UDP message error from {addr}: {e}");
                        }
                    }
                }
                Err(e) => {
                    error!("UDP recv error: {e}");
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                }
            }
        }
    });

    let state_pipe = state.clone();
    let udp_for_pipe = udp_socket.clone();
    let pipe_task = tokio::spawn(async move {
        run_named_pipe_server(state_pipe, udp_for_pipe).await;
    });

    let _ = shutdown_rx.changed().await;
    info!("Shutdown signal received, stopping HelloBridge service");
    {
        let mut guard = state.lock().await;
        guard.ble.shutdown_all();
        guard.sessions.clear();
    }
    prox_task.abort();
    ble_task.abort();
    tcp_task.abort();
    udp_task.abort();
    pipe_task.abort();
    Ok(())
}

async fn handle_tcp_client(
    state: Arc<Mutex<AppState>>,
    stream: TcpStream,
    peer_ip: String,
) -> Result<()> {
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();
    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let msg: WireMessage = serde_json::from_str(&line)?;
        if let Some(reply) =
            handle_wire_message(state.clone(), msg, Some(peer_ip.clone()), None).await?
        {
            let mut out = serde_json::to_vec(&reply)?;
            out.push(b'\n');
            writer.write_all(&out).await?;
        }
    }
    Ok(())
}

async fn handle_wire_message(
    state: Arc<Mutex<AppState>>,
    msg: WireMessage,
    peer_ip: Option<String>,
    _udp: Option<Arc<UdpSocket>>,
) -> Result<Option<WireMessage>> {
    match msg {
        WireMessage::Ping { device_id } => {
            let mut guard = state.lock().await;
            if let Some(ip) = peer_ip {
                if let Some(dev) = guard
                    .config
                    .paired_devices
                    .iter_mut()
                    .find(|d| d.device_id == device_id)
                {
                    if dev.last_ip.as_deref() != Some(&ip) {
                        dev.last_ip = Some(ip);
                        let _ = save_config(&guard.config_path, &guard.config);
                    }
                }
            }
            Ok(Some(WireMessage::Pong {
                pc_name: guard.config.pc_name.clone(),
            }))
        }
        WireMessage::LockRequest {
            device_id,
            timestamp_ms,
            nonce_b64,
            mac_b64,
        } => {
            let mut guard = state.lock().await;
            if let Ok(fresh) = load_config(&guard.config_path) {
                guard.config = fresh;
            }
            let Some(device) = guard
                .config
                .paired_devices
                .iter()
                .find(|d| d.device_id == device_id)
                .cloned()
            else {
                return Ok(Some(WireMessage::LockResponse {
                    ok: false,
                    message: "Unknown device".into(),
                }));
            };

            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64;
            if now_ms.abs_diff(timestamp_ms) > 120_000 {
                return Ok(Some(WireMessage::LockResponse {
                    ok: false,
                    message: "Lock request timestamp expired".into(),
                }));
            }

            let mut pk_vec = B64.decode(&device.pair_key_b64)?;
            if pk_vec.len() != 32 {
                pk_vec.zeroize();
                return Ok(Some(WireMessage::LockResponse {
                    ok: false,
                    message: "Invalid stored pair key".into(),
                }));
            }
            let mut pair_key = [0u8; 32];
            pair_key.copy_from_slice(&pk_vec);
            pk_vec.zeroize();

            let valid = verify_lock_mac(&pair_key, &device_id, timestamp_ms, &nonce_b64, &mac_b64);
            pair_key.zeroize();
            if !valid {
                return Ok(Some(WireMessage::LockResponse {
                    ok: false,
                    message: "Invalid HMAC signature".into(),
                }));
            }

            info!(
                "Verified remote lock request from {} ({})",
                device.device_name, device.device_id
            );
            drop(guard);

            match lock_windows_workstation() {
                Ok(()) => Ok(Some(WireMessage::LockResponse {
                    ok: true,
                    message: "PC locked".into(),
                })),
                Err(e) => {
                    warn!("Remote lock failed: {e}");
                    Ok(Some(WireMessage::LockResponse {
                        ok: false,
                        message: format!("Lock failed: {e}"),
                    }))
                }
            }
        }
        WireMessage::UnlockResponse {
            session_id,
            device_id,
            phone_ephemeral_pk_b64,
            nonce_gcm_b64,
            ciphertext_b64,
            error,
        } => {
            let mut guard = state.lock().await;
            if let Some(err_msg) = error {
                if let Some(sess) = guard.sessions.get_mut(&session_id) {
                    sess.status = SessionStatus::Denied(err_msg);
                }
                guard.ble.stop();
                return Ok(None);
            }

            let device = guard
                .config
                .paired_devices
                .iter()
                .find(|d| d.device_id == device_id)
                .cloned()
                .ok_or_else(|| anyhow!("unknown device_id: {device_id}"))?;

            let mut pair_key_vec = B64.decode(&device.pair_key_b64)?;
            if pair_key_vec.len() != 32 {
                pair_key_vec.zeroize();
                return Err(anyhow!("invalid pair_key length"));
            }
            let mut pair_key = [0u8; 32];
            pair_key.copy_from_slice(&pair_key_vec);
            pair_key_vec.zeroize();

            let ph_pk_vec = B64.decode(&phone_ephemeral_pk_b64)?;
            if ph_pk_vec.len() != 32 {
                pair_key.zeroize();
                return Err(anyhow!("invalid phone ephemeral pk"));
            }
            let mut ph_pk_arr = [0u8; 32];
            ph_pk_arr.copy_from_slice(&ph_pk_vec);
            let ph_pk = PublicKey::from(ph_pk_arr);

            let enc_cred = device
                .encrypted_credential
                .clone()
                .or_else(|| guard.config.encrypted_credential.clone())
                .ok_or_else(|| anyhow!("no encrypted credential configured"))?;

            let sess = guard
                .sessions
                .get_mut(&session_id)
                .ok_or_else(|| anyhow!("session not found or expired: {session_id}"))?;

            let eph_shared = *sess.pc_eph_sk.diffie_hellman(&ph_pk).as_bytes();
            let mut session_key =
                derive_unlock_session_key(&pair_key, &eph_shared, &sess.challenge_nonce);
            pair_key.zeroize();

            let mut k_unlock = open_unlock_response(
                &session_key,
                &sess.session_id,
                &sess.challenge_nonce,
                &nonce_gcm_b64,
                &ciphertext_b64,
            )?;
            session_key.zeroize();

            let cred = decrypt_credential(&k_unlock, &enc_cred)?;
            k_unlock.zeroize();

            info!(
                "Session {session_id} unlocked via device {} ({})",
                device.device_name, device.device_id
            );
            sess.status = SessionStatus::Unlocked(cred);
            guard.ble.stop();

            if let Some(ip) = peer_ip {
                if let Some(dev) = guard
                    .config
                    .paired_devices
                    .iter_mut()
                    .find(|d| d.device_id == device_id)
                {
                    if dev.last_ip.as_deref() != Some(&ip) {
                        dev.last_ip = Some(ip);
                        let _ = save_config(&guard.config_path, &guard.config);
                    }
                }
            }
            Ok(None)
        }
        _ => Ok(None),
    }
}

fn create_pipe_instance() -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    use tokio::net::windows::named_pipe::ServerOptions;
    use windows::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};

    // Allow SYSTEM (LogonUI), Builtin Admins, and Interactive Users.
    let sddl: Vec<u16> = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;IU)\0"
        .encode_utf16()
        .collect();

    let mut sd = PSECURITY_DESCRIPTOR::default();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            windows::core::PCWSTR(sddl.as_ptr()),
            1, // SDDL_REVISION_1
            &mut sd,
            None,
        )
    };

    if ok.is_ok() {
        let mut sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: false.into(),
        };
        let res = unsafe {
            ServerOptions::new()
                .first_pipe_instance(false)
                .create_with_security_attributes_raw(
                    PIPE_NAME,
                    &mut sa as *mut SECURITY_ATTRIBUTES as *mut std::ffi::c_void,
                )
        };
        unsafe {
            let _ = windows::Win32::Foundation::LocalFree(windows::Win32::Foundation::HLOCAL(
                sd.0,
            ));
        }
        res
    } else {
        ServerOptions::new().create(PIPE_NAME)
    }
}

async fn run_named_pipe_server(state: Arc<Mutex<AppState>>, udp_socket: Arc<UdpSocket>) {
    loop {
        let server = match create_pipe_instance() {
            Ok(s) => s,
            Err(e) => {
                error!("Failed to create named pipe {PIPE_NAME}: {e}");
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                continue;
            }
        };

        if let Err(e) = server.connect().await {
            warn!("Named pipe connect error: {e}");
            continue;
        }

        let st = state.clone();
        let udp = udp_socket.clone();
        tokio::spawn(async move {
            let (reader, mut writer) = tokio::io::split(server);
            let mut lines = BufReader::new(reader).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if line.trim().is_empty() {
                    continue;
                }
                let resp = match serde_json::from_str::<PipeRequest>(&line) {
                    Ok(req) => handle_pipe_request(st.clone(), udp.clone(), req).await,
                    Err(e) => PipeResponse {
                        status: "error".into(),
                        message: format!("bad pipe request: {e}"),
                        domain: None,
                        username: None,
                        password: None,
                    },
                };
                if let Ok(mut out) = serde_json::to_vec(&resp) {
                    out.push(b'\n');
                    if writer.write_all(&out).await.is_err() {
                        break;
                    }
                }
            }
        });
    }
}

async fn handle_pipe_request(
    state: Arc<Mutex<AppState>>,
    udp_socket: Arc<UdpSocket>,
    req: PipeRequest,
) -> PipeResponse {
    match req {
        PipeRequest::StartUnlockSession { session_id, .. } => {
            let (challenge_msg, targets, port) = {
                let mut guard = state.lock().await;
                // Reload config in case CLI just paired or updated credentials
                if let Ok(fresh) = load_config(&guard.config_path) {
                    guard.config = fresh;
                }
                if guard.config.encrypted_credential.is_none()
                    || guard.config.paired_devices.is_empty()
                {
                    return PipeResponse {
                        status: "not_configured".into(),
                        message: "HelloBridge not paired or credential not enrolled".into(),
                        domain: None,
                        username: None,
                        password: None,
                    };
                }

                let challenge_nonce = random_bytes_32();
                let (pc_eph_sk, pc_eph_pk) = generate_static_keypair();
                let pc_eph_pk_b64 = B64.encode(pc_eph_pk.as_bytes());
                let timestamp_ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis() as u64;

                // Pick preferred device if set and still paired; otherwise default to the first paired device.
                let target_device = guard
                    .config
                    .preferred_device_id
                    .as_ref()
                    .and_then(|pref_id| {
                        guard
                            .config
                            .paired_devices
                            .iter()
                            .find(|d| &d.device_id == pref_id)
                    })
                    .or_else(|| guard.config.paired_devices.first())
                    .cloned();

                let target_device_id = target_device.as_ref().map(|d| d.device_id.clone());

                let msg = WireMessage::UnlockChallenge {
                    session_id: session_id.clone(),
                    pc_name: guard.config.pc_name.clone(),
                    nonce_b64: B64.encode(challenge_nonce),
                    pc_ephemeral_pk_b64: pc_eph_pk_b64,
                    timestamp_ms,
                    target_device_id,
                };

                let mut ble_retry_bytes: Option<Vec<u8>> = None;
                if let Ok(challenge_bytes) = serde_json::to_vec(&msg) {
                    if guard.ble.start_challenge(challenge_bytes.clone()).is_err() {
                        ble_retry_bytes = Some(challenge_bytes);
                    }
                }

                guard.sessions.insert(
                    session_id.clone(),
                    ActiveSession {
                        session_id: session_id.clone(),
                        challenge_nonce,
                        pc_eph_sk,
                        pc_eph_pk,
                        status: SessionStatus::Waiting,
                    },
                );

                // Auto-expire session after 35s so BLE Unlock advertising never gets stuck
                // and Control (Remote Lock) advertising always resumes cleanly.
                {
                    let st_timeout = state.clone();
                    let sid_timeout = session_id.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(std::time::Duration::from_secs(35)).await;
                        let mut g = st_timeout.lock().await;
                        if g.sessions.remove(&sid_timeout).is_some() {
                            info!("Unlock session {sid_timeout} timed out (35s); resuming BLE Control");
                            if g.sessions.is_empty() {
                                g.ble.stop();
                            }
                        }
                    });
                }

                if let Some(retry_bytes) = ble_retry_bytes {
                    let st_retry = state.clone();
                    let sid_retry = session_id.clone();
                    tokio::spawn(async move {
                        for _ in 0..30 {
                            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                            let mut g = st_retry.lock().await;
                            let still_waiting = matches!(
                                g.sessions.get(&sid_retry).map(|s| &s.status),
                                Some(SessionStatus::Waiting)
                            );
                            if !still_waiting {
                                break;
                            }
                            if g.ble.start_challenge(retry_bytes.clone()).is_ok() {
                                info!("BLE GATT retry succeeded for session {sid_retry}");
                                break;
                            }
                        }
                    });
                }

                let ips: Vec<String> = target_device
                    .as_ref()
                    .and_then(|d| d.last_ip.clone())
                    .into_iter()
                    .collect();
                (msg, ips, guard.config.port)
            };

            if let Ok(payload) = serde_json::to_vec(&challenge_msg) {
                let _ = udp_socket
                    .send_to(&payload, format!("255.255.255.255:{port}"))
                    .await;
                for ip in targets {
                    let _ = udp_socket.send_to(&payload, format!("{ip}:{port}")).await;
                }
            }

            PipeResponse {
                status: "waiting".into(),
                message: "Wake signal sent to paired phone(s)".into(),
                domain: None,
                username: None,
                password: None,
            }
        }
        PipeRequest::PollUnlockResult { session_id } => {
            let mut guard = state.lock().await;
            let Some(sess) = guard.sessions.get_mut(&session_id) else {
                return PipeResponse {
                    status: "error".into(),
                    message: "Unknown session".into(),
                    domain: None,
                    username: None,
                    password: None,
                };
            };

            match &sess.status {
                SessionStatus::Waiting => PipeResponse {
                    status: "waiting".into(),
                    message: "Waiting for phone biometric verification...".into(),
                    domain: None,
                    username: None,
                    password: None,
                },
                SessionStatus::Denied(reason) => {
                    let msg = reason.clone();
                    guard.sessions.remove(&session_id);
                    PipeResponse {
                        status: "denied".into(),
                        message: msg,
                        domain: None,
                        username: None,
                        password: None,
                    }
                }
                SessionStatus::Unlocked(cred) => {
                    let resp = PipeResponse {
                        status: "unlocked".into(),
                        message: "Biometric unlock verified".into(),
                        domain: Some(cred.domain.clone()),
                        username: Some(cred.username.clone()),
                        password: Some(cred.password.clone()),
                    };
                    // Consume and zeroize session immediately
                    guard.sessions.remove(&session_id);
                    resp
                }
            }
        }
        PipeRequest::CancelUnlockSession { session_id } => {
            let mut guard = state.lock().await;
            guard.sessions.remove(&session_id);
            if guard.sessions.is_empty() {
                guard.ble.stop();
            }
            PipeResponse {
                status: "cancelled".into(),
                message: "Session cancelled".into(),
                domain: None,
                username: None,
                password: None,
            }
        }
        PipeRequest::GetProximityStatus => {
            let guard = state.lock().await;
            let snap = guard.proximity.snapshot();
            let status_str = if !snap.enabled {
                "disabled"
            } else if let Some(away) = snap.away_elapsed_secs {
                "away_counting"
            } else if snap.armed_near {
                "armed_near"
            } else {
                "waiting_near"
            };
            let msg = match (snap.enabled, snap.rssi_dbm, snap.away_elapsed_secs) {
                (false, Some(r), _) => format!(
                    "已关闭（当前检测到 {} 信号: {} dBm）",
                    snap.device_name.as_deref().unwrap_or("手机"),
                    r
                ),
                (false, None, _) => "已关闭（打开开关后开始监测手机距离）".into(),
                (true, Some(r), Some(away)) => format!(
                    "手机正在离开：{} dBm（阈值 {} dBm），{} / {} 秒后自动锁屏",
                    r, snap.rssi_threshold, away, snap.away_timeout_secs
                ),
                (true, None, Some(away)) => format!(
                    "手机信号已丢失，{} / {} 秒后自动锁屏",
                    away, snap.away_timeout_secs
                ),
                (true, Some(r), None) if snap.armed_near => {
                    if snap.rssi_threshold <= -120 {
                        format!(
                            "已布防（断开锁屏模式）· {} 在线（{} dBm）",
                            snap.device_name.as_deref().unwrap_or("手机"),
                            r
                        )
                    } else {
                        format!(
                            "已布防 · {} 在附近（{} dBm，阈值 {} dBm）",
                            snap.device_name.as_deref().unwrap_or("手机"),
                            r,
                            snap.rssi_threshold
                        )
                    }
                }
                (true, Some(r), None) => format!(
                    "等待靠近以布防 · 当前 {} dBm（需 >= {} dBm）",
                    r, snap.rssi_threshold
                ),
                (true, None, None) => {
                    "等待手机蓝牙信号（请确认手机端已开启「离席自动锁屏广播」）".into()
                }
            };
            PipeResponse {
                status: status_str.into(),
                message: msg,
                domain: None,
                username: None,
                password: None,
            }
        }
        PipeRequest::SetPairingBlePause { paused } => {
            {
                let mut guard = state.lock().await;
                guard.ble.set_pairing_paused(paused);
            }
            if paused {
                let st_auto = state.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(125)).await;
                    let mut g = st_auto.lock().await;
                    g.ble.set_pairing_paused(false);
                });
            }
            PipeResponse {
                status: "ok".into(),
                message: format!("pairing_paused={paused}"),
                domain: None,
                username: None,
                password: None,
            }
        }
    }
}

/// Locks the active interactive Windows desktop, safely supporting both Session 0 LocalSystem
/// service context (via WTSQueryUserToken + CreateProcessAsUserW) and interactive console mode.
fn lock_windows_workstation() -> Result<()> {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::RemoteDesktop::{
        WTSDisconnectSession, WTSGetActiveConsoleSessionId, WTSQueryUserToken,
        WTS_CURRENT_SERVER_HANDLE,
    };
    use windows::Win32::System::Shutdown::LockWorkStation;
    use windows::Win32::System::Threading::{
        CreateProcessAsUserW, CREATE_NO_WINDOW, PROCESS_INFORMATION, STARTUPINFOW,
    };

    unsafe {
        // 1. Try Session-0 -> Active Console Session user-token launch of LockWorkStation
        let session_id = WTSGetActiveConsoleSessionId();
        if session_id != 0xFFFF_FFFF {
            let mut user_token = HANDLE::default();
            if WTSQueryUserToken(session_id, &mut user_token).is_ok() {
                let mut desktop: Vec<u16> = "winsta0\\default\0".encode_utf16().collect();
                let mut cmdline: Vec<u16> = "rundll32.exe user32.dll,LockWorkStation\0"
                    .encode_utf16()
                    .collect();
                let si = STARTUPINFOW {
                    cb: std::mem::size_of::<STARTUPINFOW>() as u32,
                    lpDesktop: PWSTR(desktop.as_mut_ptr()),
                    ..Default::default()
                };
                let mut pi = PROCESS_INFORMATION::default();
                let created = CreateProcessAsUserW(
                    user_token,
                    PCWSTR::null(),
                    PWSTR(cmdline.as_mut_ptr()),
                    None,
                    None,
                    false,
                    CREATE_NO_WINDOW,
                    None,
                    PCWSTR::null(),
                    &si,
                    &mut pi,
                );
                let _ = CloseHandle(user_token);
                if created.is_ok() {
                    let _ = CloseHandle(pi.hThread);
                    let _ = CloseHandle(pi.hProcess);
                    return Ok(());
                }
            }
        }

        // 2. Interactive fallback (e.g. --console mode)
        if LockWorkStation().is_ok() {
            return Ok(());
        }

        // 3. Final Session-0 fallback: disconnect active console session to lock screen
        if session_id != 0xFFFF_FFFF
            && WTSDisconnectSession(WTS_CURRENT_SERVER_HANDLE, session_id, false).is_ok()
        {
            return Ok(());
        }
    }

    Err(anyhow!("Unable to lock Windows workstation"))
}
