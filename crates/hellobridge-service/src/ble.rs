use anyhow::{anyhow, Result};
use hellobridge_proto::derive_pc_ble_uuid_u128;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc::UnboundedSender;
use tracing::{info, warn};
use windows::{
    core::GUID,
    Devices::Bluetooth::GenericAttributeProfile::{
        GattCharacteristicProperties, GattLocalCharacteristic, GattLocalCharacteristicParameters,
        GattProtectionLevel, GattReadRequestedEventArgs, GattServiceProvider,
        GattServiceProviderAdvertisingParameters, GattWriteOption, GattWriteRequestedEventArgs,
    },
    Foundation::TypedEventHandler,
    Storage::Streams::{DataReader, DataWriter},
};

/// 7e110b01-8890-4a1c-9c3a-000000000001 (Unlock Service: advertised ONLY while PC is locked)
const SERVICE_UUID: GUID = GUID::from_u128(0x7e110b01_8890_4a1c_9c3a_000000000001);
/// 7e110b01-8890-4a1c-9c3a-000000000002 (Read: UnlockChallenge JSON)
const CHALLENGE_CHAR_UUID: GUID = GUID::from_u128(0x7e110b01_8890_4a1c_9c3a_000000000002);
/// 7e110b01-8890-4a1c-9c3a-000000000003 (Write: UnlockResponse JSON + '\n')
const RESPONSE_CHAR_UUID: GUID = GUID::from_u128(0x7e110b01_8890_4a1c_9c3a_000000000003);

/// 7e110b01-8890-4a1c-9c3a-000000000020 (Control Service: advertised ONLY while PC is idle/unlocked)
const CONTROL_SERVICE_UUID: GUID = GUID::from_u128(0x7e110b01_8890_4a1c_9c3a_000000000020);
/// 7e110b01-8890-4a1c-9c3a-000000000021 (Write: LockRequest JSON + '\n')
const CONTROL_CHAR_UUID: GUID = GUID::from_u128(0x7e110b01_8890_4a1c_9c3a_000000000021);
/// ...22 (Notify: instant "unlock wake" push to an already-connected phone)
const WAKE_NOTIFY_CHAR_UUID: GUID = GUID::from_u128(0x7e110b01_8890_4a1c_9c3a_000000000022);
/// ...23 (Read: current UnlockChallenge JSON, same payload as the Unlock service)
const WAKE_CHALLENGE_CHAR_UUID: GUID = GUID::from_u128(0x7e110b01_8890_4a1c_9c3a_000000000023);

/// Coordinates Unlock GATT Server and Control (Remote Lock) GATT Server so AT MOST ONE
/// GattServiceProvider advertises at any time, preventing Windows/MediaTek BLE slot collisions.
pub struct BleGattUnlockServer {
    pc_name: String,
    unlock_provider: Option<GattServiceProvider>,
    _challenge_char: Option<GattLocalCharacteristic>,
    _response_char: Option<GattLocalCharacteristic>,
    challenge_payload: Arc<Mutex<Vec<u8>>>,
    unlock_rx_buf: Arc<Mutex<Vec<u8>>>,
    unlock_advertising: bool,

    control_provider: Option<GattServiceProvider>,
    _control_char: Option<GattLocalCharacteristic>,
    wake_notify_char: Option<GattLocalCharacteristic>,
    _wake_challenge_char: Option<GattLocalCharacteristic>,
    control_rx_buf: Arc<Mutex<Vec<u8>>>,
    control_advertising: bool,
    pairing_paused: bool,

    response_tx: UnboundedSender<String>,
}

impl BleGattUnlockServer {
    pub fn new(response_tx: UnboundedSender<String>, pc_name: String) -> Self {
        let mut s = Self {
            pc_name,
            unlock_provider: None,
            _challenge_char: None,
            _response_char: None,
            challenge_payload: Arc::new(Mutex::new(b"{}".to_vec())),
            unlock_rx_buf: Arc::new(Mutex::new(Vec::new())),
            unlock_advertising: false,
            control_provider: None,
            _control_char: None,
            wake_notify_char: None,
            _wake_challenge_char: None,
            control_rx_buf: Arc::new(Mutex::new(Vec::new())),
            control_advertising: false,
            pairing_paused: false,
            response_tx,
        };
        // Start Control (Remote Lock) advertising immediately on service boot
        if let Err(e) = s.resume_control_advertising() {
            warn!("Initial BLE Control Server start failed (LAN still active): {e:?}");
        }
        // Pre-create the Unlock GATT provider at service start (not advertising yet) so the first
        // unlock after boot does not pay the lazy-init cost.
        if let Err(e) = s.ensure_unlock_initialized() {
            warn!("Initial BLE Unlock Server pre-init failed (will retry on first challenge): {e:?}");
        }
        s
    }

    fn ensure_unlock_initialized(&mut self) -> Result<()> {
        if self.unlock_provider.is_some() {
            return Ok(());
        }

        let unlock_uuid = GUID::from_u128(derive_pc_ble_uuid_u128(&self.pc_name, "unlock"));
        let create_res = GattServiceProvider::CreateAsync(unlock_uuid)?.get()?;
        let provider = create_res.ServiceProvider()?;
        let service = provider.Service()?;

        // 1. Challenge Read Characteristic
        let ch_params = GattLocalCharacteristicParameters::new()?;
        ch_params.SetCharacteristicProperties(GattCharacteristicProperties::Read)?;
        ch_params.SetReadProtectionLevel(GattProtectionLevel::Plain)?;
        let challenge_char = service
            .CreateCharacteristicAsync(CHALLENGE_CHAR_UUID, &ch_params)?
            .get()?
            .Characteristic()?;

        let challenge_store = self.challenge_payload.clone();
        challenge_char.ReadRequested(&TypedEventHandler::<
            GattLocalCharacteristic,
            GattReadRequestedEventArgs,
        >::new(move |_sender, args| {
            if let Some(args) = args {
                let deferral = args.GetDeferral()?;
                if let Ok(req) = args.GetRequestAsync()?.get() {
                    let offset = req.Offset()? as usize;
                    info!("BLE GATT Unlock ReadRequested (offset={offset})");
                    let data = challenge_store
                        .lock()
                        .map(|g| g.clone())
                        .unwrap_or_default();
                    let slice = if offset < data.len() {
                        &data[offset..]
                    } else {
                        &[]
                    };
                    let writer = DataWriter::new()?;
                    if !slice.is_empty() {
                        writer.WriteBytes(slice)?;
                    }
                    let buf = writer.DetachBuffer()?;
                    let _ = req.RespondWithValue(&buf);
                }
                let _ = deferral.Complete();
            }
            Ok(())
        }))?;

        // 2. Response Write Characteristic
        let resp_params = GattLocalCharacteristicParameters::new()?;
        resp_params.SetCharacteristicProperties(
            GattCharacteristicProperties::Write
                | GattCharacteristicProperties::WriteWithoutResponse,
        )?;
        resp_params.SetWriteProtectionLevel(GattProtectionLevel::Plain)?;
        let response_char = service
            .CreateCharacteristicAsync(RESPONSE_CHAR_UUID, &resp_params)?
            .get()?
            .Characteristic()?;

        let rx_buf = self.unlock_rx_buf.clone();
        let tx = self.response_tx.clone();
        response_char.WriteRequested(&TypedEventHandler::<
            GattLocalCharacteristic,
            GattWriteRequestedEventArgs,
        >::new(move |_sender, args| {
            if let Some(args) = args {
                let deferral = args.GetDeferral()?;
                if let Ok(req) = args.GetRequestAsync()?.get() {
                    let val = req.Value()?;
                    let len = val.Length()? as usize;
                    info!("BLE GATT Unlock WriteRequested (len={len})");
                    if len > 0 {
                        let reader = DataReader::FromBuffer(&val)?;
                        let mut chunk = vec![0u8; len];
                        reader.ReadBytes(&mut chunk)?;
                        if let Ok(mut buf) = rx_buf.lock() {
                            buf.extend_from_slice(&chunk);
                            if buf.len() > 16384 {
                                buf.clear();
                            }
                            while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                                let line_bytes: Vec<u8> = buf.drain(..=pos).collect();
                                if let Ok(line) = String::from_utf8(line_bytes) {
                                    let trimmed = line.trim().to_string();
                                    if !trimmed.is_empty() {
                                        let _ = tx.send(trimmed);
                                    }
                                }
                            }
                        }
                    }
                    if req.Option()? == GattWriteOption::WriteWithResponse {
                        let _ = req.Respond();
                    }
                }
                let _ = deferral.Complete();
            }
            Ok(())
        }))?;

        self.unlock_provider = Some(provider);
        self._challenge_char = Some(challenge_char);
        self._response_char = Some(response_char);
        info!("Windows BLE GATT Unlock Server initialized");
        Ok(())
    }

    fn ensure_control_initialized(&mut self) -> Result<()> {
        if self.control_provider.is_some() {
            return Ok(());
        }

        let control_uuid = GUID::from_u128(derive_pc_ble_uuid_u128(&self.pc_name, "control"));
        let create_res = GattServiceProvider::CreateAsync(control_uuid)?.get()?;
        let provider = create_res.ServiceProvider()?;
        let service = provider.Service()?;

        let params = GattLocalCharacteristicParameters::new()?;
        params.SetCharacteristicProperties(
            GattCharacteristicProperties::Write
                | GattCharacteristicProperties::WriteWithoutResponse,
        )?;
        params.SetWriteProtectionLevel(GattProtectionLevel::Plain)?;
        let control_char = service
            .CreateCharacteristicAsync(CONTROL_CHAR_UUID, &params)?
            .get()?
            .Characteristic()?;

        let rx_buf = self.control_rx_buf.clone();
        let tx = self.response_tx.clone();
        control_char.WriteRequested(&TypedEventHandler::<
            GattLocalCharacteristic,
            GattWriteRequestedEventArgs,
        >::new(move |_sender, args| {
            if let Some(args) = args {
                let deferral = args.GetDeferral()?;
                if let Ok(req) = args.GetRequestAsync()?.get() {
                    let val = req.Value()?;
                    let len = val.Length()? as usize;
                    info!("BLE GATT Control WriteRequested (len={len})");
                    if len > 0 {
                        let reader = DataReader::FromBuffer(&val)?;
                        let mut chunk = vec![0u8; len];
                        reader.ReadBytes(&mut chunk)?;
                        if let Ok(mut buf) = rx_buf.lock() {
                            buf.extend_from_slice(&chunk);
                            if buf.len() > 8192 {
                                buf.clear();
                            }
                            while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                                let line_bytes: Vec<u8> = buf.drain(..=pos).collect();
                                if let Ok(line) = String::from_utf8(line_bytes) {
                                    let trimmed = line.trim().to_string();
                                    if !trimmed.is_empty() {
                                        let _ = tx.send(trimmed);
                                    }
                                }
                            }
                        }
                    }
                    if req.Option()? == GattWriteOption::WriteWithResponse {
                        let _ = req.Respond();
                    }
                }
                let _ = deferral.Complete();
            }
            Ok(())
        }))?;

        // Persistent-connection fast path: phone subscribes to Notify, we push on each new challenge,
        // phone then reads the challenge from the Read characteristic over the same link.
        let notify_params = GattLocalCharacteristicParameters::new()?;
        notify_params.SetCharacteristicProperties(GattCharacteristicProperties::Notify)?;
        let notify_char = service
            .CreateCharacteristicAsync(WAKE_NOTIFY_CHAR_UUID, &notify_params)?
            .get()?
            .Characteristic()?;
        let read_params = GattLocalCharacteristicParameters::new()?;
        read_params.SetCharacteristicProperties(GattCharacteristicProperties::Read)?;
        read_params.SetReadProtectionLevel(GattProtectionLevel::Plain)?;
        let wake_read_char = service
            .CreateCharacteristicAsync(WAKE_CHALLENGE_CHAR_UUID, &read_params)?
            .get()?
            .Characteristic()?;
        let challenge_store = self.challenge_payload.clone();
        wake_read_char.ReadRequested(&TypedEventHandler::<
            GattLocalCharacteristic,
            GattReadRequestedEventArgs,
        >::new(move |_sender, args| {
            if let Some(args) = args {
                let deferral = args.GetDeferral()?;
                if let Ok(req) = args.GetRequestAsync()?.get() {
                    let offset = req.Offset()? as usize;
                    info!("BLE GATT Control/WakeChallenge ReadRequested (offset={offset})");
                    let data = challenge_store.lock().map(|g| g.clone()).unwrap_or_default();
                    let slice = if offset < data.len() { &data[offset..] } else { &[] };
                    let writer = DataWriter::new()?;
                    if !slice.is_empty() {
                        writer.WriteBytes(slice)?;
                    }
                    let buf = writer.DetachBuffer()?;
                    let _ = req.RespondWithValue(&buf);
                }
                let _ = deferral.Complete();
            }
            Ok(())
        }))?;
        self.wake_notify_char = Some(notify_char);
        self._wake_challenge_char = Some(wake_read_char);

        self.control_provider = Some(provider);
        self._control_char = Some(control_char);
        info!("Windows BLE GATT Control Server (Remote Lock) initialized");
        Ok(())
    }

    fn pause_control_advertising(&mut self) {
        if self.control_advertising {
            if let Some(provider) = &self.control_provider {
                let _ = provider.StopAdvertising();
            }
            self.control_advertising = false;
            info!("BLE GATT Control Server advertising paused for unlock session");
        }
    }

    pub fn set_pairing_paused(&mut self, paused: bool) {
        self.pairing_paused = paused;
        if paused {
            self.pause_control_advertising();
        } else {
            let _ = self.resume_control_advertising();
        }
    }

    pub fn resume_control_advertising(&mut self) -> Result<()> {
        if self.unlock_advertising || self.pairing_paused {
            return Ok(());
        }
        self.ensure_control_initialized()?;
        if !self.control_advertising {
            if let Some(provider) = &self.control_provider {
                let adv_params = GattServiceProviderAdvertisingParameters::new()?;
                adv_params.SetIsConnectable(true)?;
                adv_params.SetIsDiscoverable(true)?;
                provider.StartAdvertisingWithParameters(&adv_params)?;
                self.control_advertising = true;
                info!("BLE GATT Control Server (Remote Lock) advertising active");
            }
        }
        Ok(())
    }

    pub fn start_challenge(&mut self, challenge_json: Vec<u8>) -> Result<()> {
        if let Ok(mut guard) = self.challenge_payload.lock() {
            *guard = challenge_json.clone();
        }
        // Fast path: push to any phone already connected & subscribed on the Control service.
        if let Some(nc) = &self.wake_notify_char {
            match (|| -> Result<usize> {
                let w = DataWriter::new()?;
                w.WriteBytes(b"W")?;
                let res = nc.NotifyValueAsync(&w.DetachBuffer()?)?.get()?;
                Ok(res.Size()? as usize)
            })() {
                Ok(n) => info!("BLE wake notify pushed to {n} subscribed client(s)"),
                Err(e) => warn!("BLE wake notify failed: {e:?}"),
            }
        }

        // Pause Control advertising FIRST so only ONE GATT service advertises at a time!
        self.pause_control_advertising();

        if let Err(e) = self.ensure_unlock_initialized() {
            warn!("BLE GATT Unlock Server init failed (LAN fallback still active): {e:?}");
            return Err(e);
        }
        if let Ok(mut guard) = self.challenge_payload.lock() {
            *guard = challenge_json;
        }
        if let Ok(mut buf) = self.unlock_rx_buf.lock() {
            buf.clear();
        }

        let Some(provider) = &self.unlock_provider else {
            return Err(anyhow!("GATT unlock provider missing"));
        };

        if !self.unlock_advertising {
            let adv_params = GattServiceProviderAdvertisingParameters::new()?;
            adv_params.SetIsConnectable(true)?;
            adv_params.SetIsDiscoverable(true)?;
            provider.StartAdvertisingWithParameters(&adv_params)?;
            self.unlock_advertising = true;
            info!("BLE GATT Unlock Server advertising started (connectable + discoverable)");
        }
        Ok(())
    }

    pub fn stop(&mut self) {
        if let Ok(mut guard) = self.challenge_payload.lock() {
            *guard = b"{}".to_vec();
        }
        if let Ok(mut buf) = self.unlock_rx_buf.lock() {
            buf.clear();
        }
        if self.unlock_advertising {
            if let Some(provider) = &self.unlock_provider {
                if let Err(e) = provider.StopAdvertising() {
                    warn!("BLE GATT unlock stop advertising error: {e:?}");
                } else {
                    info!("BLE GATT Unlock Server advertising stopped");
                }
            }
            self.unlock_advertising = false;
        }
        // Resume Control (Remote Lock) advertising whenever unlock is not active
        if let Err(e) = self.resume_control_advertising() {
            warn!("BLE GATT Control resume error: {e:?}");
        }
    }

    pub fn shutdown_all(&mut self) {
        if self.unlock_advertising {
            if let Some(p) = &self.unlock_provider {
                let _ = p.StopAdvertising();
            }
            self.unlock_advertising = false;
        }
        if self.control_advertising {
            if let Some(p) = &self.control_provider {
                let _ = p.StopAdvertising();
            }
            self.control_advertising = false;
        }
    }
}

impl Drop for BleGattUnlockServer {
    fn drop(&mut self) {
        self.shutdown_all();
    }
}
