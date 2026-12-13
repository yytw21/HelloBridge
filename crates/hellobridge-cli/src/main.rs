use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use clap::{Parser, Subcommand};
use hellobridge_proto::{
    derive_pair_key_and_sas, encrypt_credential, generate_static_keypair, random_bytes_32,
    wrap_unlock_key_for_pairing, CredentialPayload, EncryptedCredential, PairedDevice,
    PairingQrPayload, PipeRequest, PipeResponse, WireMessage, DEFAULT_NET_PORT, PIPE_NAME,
};
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::net::UdpSocket;
use std::path::PathBuf;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::ClientOptions;
use tokio::net::TcpListener;
use x25519_dalek::PublicKey;
use zeroize::Zeroize;

#[derive(Parser)]
#[command(name = "hellobridge-cli", about = "HelloBridge enrollment, pairing, and diagnostics")]
struct Cli {
    #[arg(long, default_value = r"C:\ProgramData\HelloBridge\config.json")]
    config: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Enroll Windows credentials & pair one or more Android phones
    Enroll {
        #[arg(long, default_value = ".")]
        domain: String,
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        password: Option<String>,
        #[arg(long, default_value_t = 47833)]
        pair_port: u16,
    },
    /// Test end-to-end unlock via running HelloBridgeService
    TestUnlock {
        #[arg(long, default_value_t = 30)]
        timeout_secs: u64,
    },
    /// Show enrollment and paired devices status
    Status,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct ConfigFile {
    pc_name: String,
    port: u16,
    encrypted_credential: Option<EncryptedCredential>,
    paired_devices: Vec<PairedDevice>,
}

fn load_cfg(path: &PathBuf) -> Result<ConfigFile> {
    if !path.exists() {
        return Ok(ConfigFile {
            pc_name: std::env::var("COMPUTERNAME").unwrap_or_else(|_| "WindowsPC".into()),
            port: DEFAULT_NET_PORT,
            encrypted_credential: None,
            paired_devices: Vec::new(),
        });
    }
    Ok(serde_json::from_str(&std::fs::read_to_string(path)?)?)
}

fn save_cfg(path: &PathBuf, cfg: &ConfigFile) -> Result<()> {
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p)?;
    }
    std::fs::write(path, serde_json::to_string_pretty(cfg)?)?;
    Ok(())
}

fn detect_local_ips() -> Vec<String> {
    let mut ips = Vec::new();
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("8.8.8.8:80").is_ok() {
            if let Ok(addr) = sock.local_addr() {
                ips.push(addr.ip().to_string());
            }
        }
    }
    if ips.is_empty() {
        ips.push("127.0.0.1".into());
    }
    ips
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Status => {
            let cfg = load_cfg(&cli.config)?;
            println!("PC Name   : {}", cfg.pc_name);
            println!("Net Port  : {}", cfg.port);
            println!(
                "Credential: {}",
                if cfg.encrypted_credential.is_some() {
                    "Enrolled (AES-256-GCM envelope, key held ONLY on phone TEE)"
                } else {
                    "Not enrolled"
                }
            );
            println!("Devices   : {}", cfg.paired_devices.len());
            for d in &cfg.paired_devices {
                println!(
                    "  - {} [id={}] last_ip={:?}",
                    d.device_name, d.device_id, d.last_ip
                );
            }
        }
        Commands::Enroll {
            domain,
            username,
            password,
            pair_port,
        } => {
            let username = match username {
                Some(u) => u,
                None => std::env::var("USERNAME").unwrap_or_else(|_| "User".into()),
            };
            let password = match password {
                Some(p) => p,
                None => rpassword::prompt_password(format!(
                    "Enter Windows password for {domain}\\{username}: "
                ))?,
            };

            let mut k_unlock = random_bytes_32();
            let cred = CredentialPayload {
                domain,
                username: username.clone(),
                password,
            };
            let enc = encrypt_credential(&k_unlock, &cred)?;

            let mut cfg = load_cfg(&cli.config)?;
            cfg.encrypted_credential = Some(enc);
            save_cfg(&cli.config, &cfg)?;
            println!("Encrypted credential saved to {}", cli.config.display());

            let (sk_pc, pk_pc) = generate_static_keypair();
            let token: u32 = rand::thread_rng().gen_range(100000..999999);
            let pairing_token = token.to_string();
            let host_ips = detect_local_ips();

            let qr = PairingQrPayload {
                version: 1,
                pc_name: cfg.pc_name.clone(),
                host_ips: host_ips.clone(),
                port: pair_port,
                pc_ephemeral_pk_b64: B64.encode(pk_pc.as_bytes()),
                pairing_token: pairing_token.clone(),
                pc_ble_addr: None,
            };
            let qr_json = serde_json::to_string(&qr)?;

            println!("\n=== HelloBridge Phone Pairing ===");
            println!("Host IPs : {}", host_ips.join(", "));
            println!("Pair Port: {pair_port}");
            println!("Token    : {pairing_token}");
            println!("QR/JSON  : {qr_json}");
            println!("Waiting for phone connection (Ctrl+C to finish)...\n");

            let listener = TcpListener::bind(("0.0.0.0", pair_port)).await?;
            loop {
                let (stream, addr) = listener.accept().await?;
                let peer_ip = addr.ip().to_string();
                let (reader, mut writer) = stream.into_split();
                let mut lines = BufReader::new(reader).lines();
                if let Some(line) = lines.next_line().await? {
                    let msg: WireMessage = serde_json::from_str(&line)?;
                    if let WireMessage::PairRequest {
                        pairing_token: req_token,
                        device_id,
                        device_name,
                        phone_ephemeral_pk_b64,
                        ..
                    } = msg
                    {
                        if req_token != pairing_token {
                            let err = WireMessage::PairResponse {
                                accepted: false,
                                sas_code: String::new(),
                                wrapped_unlock_key_nonce_b64: String::new(),
                                wrapped_unlock_key_ct_b64: String::new(),
                                error: Some("Invalid pairing token".into()),
                            };
                            let mut out = serde_json::to_vec(&err)?;
                            out.push(b'\n');
                            writer.write_all(&out).await?;
                            continue;
                        }

                        let ph_pk_bytes = B64.decode(&phone_ephemeral_pk_b64)?;
                        if ph_pk_bytes.len() != 32 {
                            return Err(anyhow!("Invalid phone public key length"));
                        }
                        let mut ph_pk_arr = [0u8; 32];
                        ph_pk_arr.copy_from_slice(&ph_pk_bytes);
                        let ph_pk = PublicKey::from(ph_pk_arr);
                        let shared = sk_pc.diffie_hellman(&ph_pk);
                        let (pair_key, sas_code) =
                            derive_pair_key_and_sas(shared.as_bytes(), &pairing_token);

                        let (w_nonce, w_ct) = wrap_unlock_key_for_pairing(&pair_key, &k_unlock)?;

                        let resp = WireMessage::PairResponse {
                            accepted: true,
                            sas_code: sas_code.clone(),
                            wrapped_unlock_key_nonce_b64: w_nonce,
                            wrapped_unlock_key_ct_b64: w_ct,
                            error: None,
                        };
                        let mut out = serde_json::to_vec(&resp)?;
                        out.push(b'\n');
                        writer.write_all(&out).await?;

                        cfg.paired_devices.retain(|d| d.device_id != device_id);
                        cfg.paired_devices.push(PairedDevice {
                            device_id: device_id.clone(),
                            device_name: device_name.clone(),
                            pair_key_b64: B64.encode(pair_key),
                            last_ip: Some(peer_ip.clone()),
                            ble_addr: None,
                            encrypted_credential: cfg.encrypted_credential.clone(),
                        });
                        save_cfg(&cli.config, &cfg)?;
                        println!(
                            "Paired device: {device_name} ({device_id}) from {peer_ip} | SAS={sas_code}"
                        );
                        break;
                    }
                }
            }
            k_unlock.zeroize();
        }
        Commands::TestUnlock { timeout_secs } => {
            let client = ClientOptions::new().open(PIPE_NAME)?;
            let (reader, mut writer) = tokio::io::split(client);
            let mut lines = BufReader::new(reader).lines();

            let session_id = format!("cli-test-{}", rand::thread_rng().gen::<u32>());
            let start = PipeRequest::StartUnlockSession {
                session_id: session_id.clone(),
                timeout_ms: (timeout_secs * 1000) as u32,
            };
            let mut bytes = serde_json::to_vec(&start)?;
            bytes.push(b'\n');
            writer.write_all(&bytes).await?;

            if let Some(line) = lines.next_line().await? {
                let resp: PipeResponse = serde_json::from_str(&line)?;
                println!("Start: status={} msg={}", resp.status, resp.message);
                if resp.status == "not_configured" || resp.status == "error" {
                    return Ok(());
                }
            }

            let deadline =
                tokio::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
            while tokio::time::Instant::now() < deadline {
                tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                let poll = PipeRequest::PollUnlockResult {
                    session_id: session_id.clone(),
                };
                let mut b = serde_json::to_vec(&poll)?;
                b.push(b'\n');
                writer.write_all(&b).await?;
                if let Some(line) = lines.next_line().await? {
                    let resp: PipeResponse = serde_json::from_str(&line)?;
                    match resp.status.as_str() {
                        "waiting" => continue,
                        "unlocked" => {
                            println!(
                                "UNLOCKED! domain={:?} username={:?} (password length={})",
                                resp.domain,
                                resp.username,
                                resp.password.as_ref().map(|p| p.len()).unwrap_or(0)
                            );
                            return Ok(());
                        }
                        other => {
                            println!("Result: status={other} msg={}", resp.message);
                            return Ok(());
                        }
                    }
                }
            }
            println!("Timed out waiting for phone unlock");
        }
    }
    Ok(())
}
