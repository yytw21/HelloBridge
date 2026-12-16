use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use hkdf::Hkdf;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Custom BLE Service UUID advertised by HelloBridge PC service when lock screen is active.
pub const BLE_SERVICE_UUID: &str = "7e110b01-8890-4a1c-9c3a-000000000001";
/// Custom BLE Characteristic UUID for reading UnlockChallenge JSON.
pub const BLE_CHALLENGE_CHAR_UUID: &str = "7e110b01-8890-4a1c-9c3a-000000000002";
/// Custom BLE Characteristic UUID for writing UnlockResponse JSON (newline-terminated).
pub const BLE_RESPONSE_CHAR_UUID: &str = "7e110b01-8890-4a1c-9c3a-000000000003";
/// Custom BLE Service UUID for offline QR Pairing when PC & Phone are not on the same Wi-Fi.
pub const BLE_PAIR_SERVICE_UUID: &str = "7e110b01-8890-4a1c-9c3a-000000000010";
pub const BLE_PAIR_REQ_CHAR_UUID: &str = "7e110b01-8890-4a1c-9c3a-000000000011";
pub const BLE_PAIR_RESP_CHAR_UUID: &str = "7e110b01-8890-4a1c-9c3a-000000000012";
/// Custom BLE Service UUID always available for authenticated Phone -> PC control (e.g. Remote Lock).
pub const BLE_CONTROL_SERVICE_UUID: &str = "7e110b01-8890-4a1c-9c3a-000000000020";
pub const BLE_CONTROL_CHAR_UUID: &str = "7e110b01-8890-4a1c-9c3a-000000000021";
/// BLE Manufacturer Company ID & 4-byte magic prefix for Proximity Auto-Lock presence beacons.
pub const BLE_PRESENCE_COMPANY_ID: u16 = 0xFFFF;
pub const BLE_PRESENCE_MAGIC: &[u8; 4] = b"HBP1";
/// Default LAN UDP/TCP port for HelloBridge wake & unlock protocol.
pub const DEFAULT_NET_PORT: u16 = 47832;
/// Named pipe connecting Credential Provider DLL (LogonUI) to HelloBridgeService.
pub const PIPE_NAME: &str = r"\\.\pipe\HelloBridgeService";

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CredentialPayload {
    pub domain: String,
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedCredential {
    /// 12-byte AES-256-GCM nonce, base64-encoded.
    pub nonce_b64: String,
    /// AES-256-GCM ciphertext of JSON CredentialPayload, base64-encoded.
    pub ciphertext_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairedDevice {
    pub device_id: String,
    pub device_name: String,
    /// 32-byte shared pairing secret (base64). Used to authenticate challenges & derive session keys.
    pub pair_key_b64: String,
    /// Last known LAN IPv4 address (optional, used for fast direct wake alongside UDP broadcast & BLE).
    pub last_ip: Option<String>,
    /// Phone's BLE address if known.
    pub ble_addr: Option<String>,
    /// Per-device encrypted Windows credential (so multiple phones can each hold their own K_unlock!).
    #[serde(default)]
    pub encrypted_credential: Option<EncryptedCredential>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingQrPayload {
    pub version: u8,
    pub pc_name: String,
    pub host_ips: Vec<String>,
    pub port: u16,
    pub pc_ephemeral_pk_b64: String,
    pub pairing_token: String,
    #[serde(default)]
    pub pc_ble_addr: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WireMessage {
    PairRequest {
        pairing_token: String,
        device_id: String,
        device_name: String,
        phone_ephemeral_pk_b64: String,
        #[serde(default)]
        password_proof_b64: Option<String>,
    },
    PairResponse {
        accepted: bool,
        sas_code: String,
        /// K_unlock wrapped with AES-256-GCM(pair_key).
        wrapped_unlock_key_nonce_b64: String,
        wrapped_unlock_key_ct_b64: String,
        error: Option<String>,
    },
    UnlockChallenge {
        session_id: String,
        pc_name: String,
        nonce_b64: String,
        pc_ephemeral_pk_b64: String,
        timestamp_ms: u64,
        #[serde(default)]
        target_device_id: Option<String>,
    },
    UnlockResponse {
        session_id: String,
        device_id: String,
        phone_ephemeral_pk_b64: String,
        nonce_gcm_b64: String,
        ciphertext_b64: String,
        /// Optional error if user cancelled biometric prompt.
        error: Option<String>,
    },
    Ping {
        device_id: String,
    },
    Pong {
        pc_name: String,
    },
    LockRequest {
        device_id: String,
        timestamp_ms: u64,
        nonce_b64: String,
        mac_b64: String,
    },
    LockResponse {
        ok: bool,
        message: String,
    },
}

/// IPC messages over `\\.\pipe\HelloBridgeService` between `HelloBridgeCP.dll` and `HelloBridgeService.exe`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProximityLockConfig {
    pub enabled: bool,
    pub rssi_threshold: i16,
    pub away_timeout_secs: u64,
}

impl Default for ProximityLockConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            rssi_threshold: -127, // -127 = disconnect-only mode (any received BLE beacon keeps PC unlocked)
            away_timeout_secs: 15,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum PipeRequest {
    StartUnlockSession {
        session_id: String,
        timeout_ms: u32,
    },
    PollUnlockResult {
        session_id: String,
    },
    CancelUnlockSession {
        session_id: String,
    },
    GetProximityStatus,
    SetPairingBlePause {
        paused: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipeResponse {
    pub status: String, // "waiting" | "unlocked" | "denied" | "error" | "not_configured"
    pub message: String,
    pub domain: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
}

pub fn random_bytes_32() -> [u8; 32] {
    let mut buf = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut buf);
    buf
}

pub fn random_bytes_12() -> [u8; 12] {
    let mut buf = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut buf);
    buf
}

pub fn encrypt_credential(
    k_unlock: &[u8; 32],
    cred: &CredentialPayload,
) -> Result<EncryptedCredential> {
    let cipher = Aes256Gcm::new_from_slice(k_unlock).map_err(|e| anyhow!("{e}"))?;
    let nonce_bytes = random_bytes_12();
    let nonce = Nonce::from_slice(&nonce_bytes);
    let mut plaintext = serde_json::to_vec(cred)?;
    let ct = cipher
        .encrypt(nonce, plaintext.as_slice())
        .map_err(|e| anyhow!("encrypt credential failed: {e}"))?;
    plaintext.zeroize();
    Ok(EncryptedCredential {
        nonce_b64: B64.encode(nonce_bytes),
        ciphertext_b64: B64.encode(ct),
    })
}

pub fn decrypt_credential(
    k_unlock: &[u8; 32],
    enc: &EncryptedCredential,
) -> Result<CredentialPayload> {
    let cipher = Aes256Gcm::new_from_slice(k_unlock).map_err(|e| anyhow!("{e}"))?;
    let nonce_bytes = B64.decode(&enc.nonce_b64).context("bad nonce base64")?;
    if nonce_bytes.len() != 12 {
        return Err(anyhow!("invalid nonce length"));
    }
    let ct = B64.decode(&enc.ciphertext_b64).context("bad ct base64")?;
    let mut pt = cipher
        .decrypt(Nonce::from_slice(&nonce_bytes), ct.as_slice())
        .map_err(|e| anyhow!("decrypt credential failed: {e}"))?;
    let cred: CredentialPayload = serde_json::from_slice(&pt)?;
    pt.zeroize();
    Ok(cred)
}

pub fn derive_pair_key_and_sas(shared_secret: &[u8; 32], pairing_token: &str) -> ([u8; 32], String) {
    let hk = Hkdf::<Sha256>::new(Some(pairing_token.as_bytes()), shared_secret);
    let mut pair_key = [0u8; 32];
    hk.expand(b"HelloBridge-PairKey-v1", &mut pair_key)
        .expect("32 bytes is valid");

    let mut sas_bytes = [0u8; 4];
    hk.expand(b"HelloBridge-SAS-v1", &mut sas_bytes)
        .expect("4 bytes is valid");
    let num = u32::from_be_bytes(sas_bytes) % 1_000_000;
    (pair_key, format!("{num:06}"))
}

/// Computes a non-reversible password proof bound to the ephemeral pairing key.
/// Neither side transmits the plaintext password over LAN/BLE.
pub fn compute_password_proof_b64(pair_key: &[u8; 32], password: &str) -> String {
    let hk = Hkdf::<Sha256>::new(Some(pair_key), password.as_bytes());
    let mut proof = [0u8; 32];
    hk.expand(b"HelloBridge-PwdProof-v1", &mut proof)
        .expect("32 bytes is valid");
    B64.encode(proof)
}

pub fn derive_unlock_session_key(
    pair_key: &[u8; 32],
    eph_shared: &[u8; 32],
    challenge_nonce: &[u8; 32],
) -> [u8; 32] {
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(pair_key);
    ikm[32..].copy_from_slice(eph_shared);
    let hk = Hkdf::<Sha256>::new(Some(challenge_nonce), &ikm);
    let mut out = [0u8; 32];
    hk.expand(b"HelloBridge-Unlock-v1", &mut out)
        .expect("32 bytes is valid");
    ikm.zeroize();
    out
}

pub fn wrap_unlock_key_for_pairing(
    pair_key: &[u8; 32],
    k_unlock: &[u8; 32],
) -> Result<(String, String)> {
    let cipher = Aes256Gcm::new_from_slice(pair_key).map_err(|e| anyhow!("{e}"))?;
    let nonce_bytes = random_bytes_12();
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), k_unlock.as_slice())
        .map_err(|e| anyhow!("wrap unlock key failed: {e}"))?;
    Ok((B64.encode(nonce_bytes), B64.encode(ct)))
}

pub fn seal_unlock_response(
    session_key: &[u8; 32],
    session_id: &str,
    challenge_nonce: &[u8; 32],
    k_unlock: &[u8; 32],
) -> Result<(String, String)> {
    let cipher = Aes256Gcm::new_from_slice(session_key).map_err(|e| anyhow!("{e}"))?;
    let nonce_bytes = random_bytes_12();
    let aad = build_unlock_aad(session_id, challenge_nonce);
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: k_unlock.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|e| anyhow!("seal unlock response failed: {e}"))?;
    Ok((B64.encode(nonce_bytes), B64.encode(ct)))
}

pub fn open_unlock_response(
    session_key: &[u8; 32],
    session_id: &str,
    challenge_nonce: &[u8; 32],
    nonce_gcm_b64: &str,
    ciphertext_b64: &str,
) -> Result<[u8; 32]> {
    let cipher = Aes256Gcm::new_from_slice(session_key).map_err(|e| anyhow!("{e}"))?;
    let nonce_bytes = B64.decode(nonce_gcm_b64)?;
    if nonce_bytes.len() != 12 {
        return Err(anyhow!("invalid gcm nonce length"));
    }
    let ct = B64.decode(ciphertext_b64)?;
    let aad = build_unlock_aad(session_id, challenge_nonce);
    let mut pt = cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload { msg: &ct, aad: &aad },
        )
        .map_err(|e| anyhow!("unlock response auth failed: {e}"))?;
    if pt.len() != 32 {
        pt.zeroize();
        return Err(anyhow!("invalid k_unlock length"));
    }
    let mut k_unlock = [0u8; 32];
    k_unlock.copy_from_slice(&pt);
    pt.zeroize();
    Ok(k_unlock)
}

fn build_unlock_aad(session_id: &str, challenge_nonce: &[u8; 32]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(session_id.as_bytes());
    h.update(challenge_nonce);
    h.finalize().to_vec()
}

pub fn compute_lock_mac(
    pair_key: &[u8; 32],
    device_id: &str,
    timestamp_ms: u64,
    nonce_b64: &str,
) -> String {
    use hmac::{Hmac, Mac};
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(pair_key).expect("HMAC key");
    let msg = format!("HelloBridge-Lock-v1|{device_id}|{timestamp_ms}|{nonce_b64}");
    mac.update(msg.as_bytes());
    B64.encode(mac.finalize().into_bytes())
}

pub fn compute_presence_tag(pair_key: &[u8; 32]) -> [u8; 8] {
    let mut h = Sha256::new();
    h.update(pair_key);
    h.update(b"HelloBridge-Presence-v1");
    let digest = h.finalize();
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    out
}

/// Derives a deterministic, unique 128-bit BLE Service UUID per PC (`pc_name`) and `role`
/// ("unlock" | "control" | "pair"), preventing nearby HelloBridge PCs in the same room/dorm
/// from discovering or interfering with each other over Bluetooth LE.
pub fn derive_pc_ble_uuid_u128(pc_name: &str, role: &str) -> u128 {
    let mut h = Sha256::new();
    h.update(b"HelloBridge-BLE-UUID-v2|");
    h.update(role.as_bytes());
    h.update(b"|");
    h.update(pc_name.trim().to_ascii_uppercase().as_bytes());
    let digest = h.finalize();
    let mut b = [0u8; 16];
    b[0..4].copy_from_slice(&[0x7e, 0x11, 0x0b, 0x02]);
    b[4..16].copy_from_slice(&digest[0..12]);
    b[6] = (b[6] & 0x0f) | 0x40; // RFC 4122 version 4
    b[8] = (b[8] & 0x3f) | 0x80; // RFC 4122 variant
    u128::from_be_bytes(b)
}

pub fn verify_lock_mac(
    pair_key: &[u8; 32],
    device_id: &str,
    timestamp_ms: u64,
    nonce_b64: &str,
    mac_b64: &str,
) -> bool {
    use hmac::{Hmac, Mac};
    type HmacSha256 = Hmac<Sha256>;
    let Ok(expected) = B64.decode(mac_b64) else {
        return false;
    };
    let mut mac = <HmacSha256 as Mac>::new_from_slice(pair_key).expect("HMAC key");
    let msg = format!("HelloBridge-Lock-v1|{device_id}|{timestamp_ms}|{nonce_b64}");
    mac.update(msg.as_bytes());
    mac.verify_slice(&expected).is_ok()
}

/// Helper for X25519 keypair generation with StaticSecret so async/await can hold it across steps if needed.
pub fn generate_static_keypair() -> (StaticSecret, PublicKey) {
    let sk = StaticSecret::random_from_rng(rand::thread_rng());
    let pk = PublicKey::from(&sk);
    (sk, pk)
}

pub fn generate_ephemeral_keypair() -> (EphemeralSecret, PublicKey) {
    let sk = EphemeralSecret::random_from_rng(rand::thread_rng());
    let pk = PublicKey::from(&sk);
    (sk, pk)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_envelope_and_unlock() {
        let k_unlock = random_bytes_32();
        let cred = CredentialPayload {
            domain: ".".into(),
            username: "WY137".into(),
            password: "super-secret-password".into(),
        };
        let enc = encrypt_credential(&k_unlock, &cred).unwrap();

        let (sk_pc, pk_pc) = generate_static_keypair();
        let (sk_ph, pk_ph) = generate_static_keypair();
        let shared_pc = sk_pc.diffie_hellman(&pk_ph);
        let shared_ph = sk_ph.diffie_hellman(&pk_pc);
        assert_eq!(shared_pc.as_bytes(), shared_ph.as_bytes());

        let (pair_key_pc, sas_pc) = derive_pair_key_and_sas(shared_pc.as_bytes(), "123456");
        let (pair_key_ph, sas_ph) = derive_pair_key_and_sas(shared_ph.as_bytes(), "123456");
        assert_eq!(pair_key_pc, pair_key_ph);
        assert_eq!(sas_pc, sas_ph);

        let challenge_nonce = random_bytes_32();
        let (eph_sk_pc, eph_pk_pc) = generate_static_keypair();
        let (eph_sk_ph, eph_pk_ph) = generate_static_keypair();
        let eph_shared_ph = *eph_sk_ph.diffie_hellman(&eph_pk_pc).as_bytes();
        let eph_shared_pc = *eph_sk_pc.diffie_hellman(&eph_pk_ph).as_bytes();

        let sk_sess_ph = derive_unlock_session_key(&pair_key_ph, &eph_shared_ph, &challenge_nonce);
        let sk_sess_pc = derive_unlock_session_key(&pair_key_pc, &eph_shared_pc, &challenge_nonce);
        assert_eq!(sk_sess_ph, sk_sess_pc);

        let (n_b64, ct_b64) =
            seal_unlock_response(&sk_sess_ph, "sess-1", &challenge_nonce, &k_unlock).unwrap();
        let recovered_k =
            open_unlock_response(&sk_sess_pc, "sess-1", &challenge_nonce, &n_b64, &ct_b64)
                .unwrap();
        assert_eq!(recovered_k, k_unlock);

        let dec = decrypt_credential(&recovered_k, &enc).unwrap();
        assert_eq!(dec.username, "WY137");
        assert_eq!(dec.password, "super-secret-password");
    }
}

#[cfg(test)]
mod ble_uuid_tests {
    use super::derive_pc_ble_uuid_u128;

    /// Same vectors are checked on Android (BleGattClient.deriveServiceUuid); keep them in sync.
    #[test]
    fn per_pc_uuid_vectors() {
        let u = derive_pc_ble_uuid_u128(" desktop-abc123 ", "unlock");
        assert_eq!(u, derive_pc_ble_uuid_u128("DESKTOP-ABC123", "unlock"));
        assert_ne!(u, derive_pc_ble_uuid_u128("DESKTOP-ABC124", "unlock"));
        assert_ne!(u, derive_pc_ble_uuid_u128("DESKTOP-ABC123", "control"));
        println!("unlock={:032x}", u);
        println!("control={:032x}", derive_pc_ble_uuid_u128("DESKTOP-ABC123", "control"));
        println!("pair={:032x}", derive_pc_ble_uuid_u128("DESKTOP-ABC123", "pair"));
    }
}
