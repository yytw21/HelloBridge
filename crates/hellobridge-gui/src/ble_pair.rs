use anyhow::Result;
use hellobridge_proto::derive_pc_ble_uuid_u128;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc::UnboundedSender;
use windows::{
    core::GUID,
    Devices::Bluetooth::{
        BluetoothAdapter,
        GenericAttributeProfile::{
            GattCharacteristicProperties, GattLocalCharacteristic,
            GattLocalCharacteristicParameters, GattProtectionLevel, GattReadRequestedEventArgs,
            GattServiceProvider, GattServiceProviderAdvertisingParameters, GattWriteOption,
            GattWriteRequestedEventArgs,
        },
    },
    Foundation::TypedEventHandler,
    Storage::Streams::{DataReader, DataWriter},
};

pub fn get_local_ble_mac() -> Option<String> {
    let adapter = BluetoothAdapter::GetDefaultAsync().ok()?.get().ok()?;
    let addr = adapter.BluetoothAddress().ok()?;
    if addr == 0 {
        return None;
    }
    let b = addr.to_be_bytes();
    Some(format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        b[2], b[3], b[4], b[5], b[6], b[7]
    ))
}

/// 7e110b01-8890-4a1c-9c3a-000000000010 (Offline BLE GATT Pairing Service)
const PAIR_SERVICE_UUID: GUID = GUID::from_u128(0x7e110b01_8890_4a1c_9c3a_000000000010);
/// 7e110b01-8890-4a1c-9c3a-000000000011 (Write: PairRequest JSON + '\n')
const PAIR_REQ_UUID: GUID = GUID::from_u128(0x7e110b01_8890_4a1c_9c3a_000000000011);
/// 7e110b01-8890-4a1c-9c3a-000000000012 (Read: PairResponse JSON)
const PAIR_RESP_UUID: GUID = GUID::from_u128(0x7e110b01_8890_4a1c_9c3a_000000000012);

pub struct BleGattPairServer {
    provider: GattServiceProvider,
    _req_char: GattLocalCharacteristic,
    _resp_char: GattLocalCharacteristic,
    resp_payload: Arc<Mutex<Vec<u8>>>,
}

impl BleGattPairServer {
    pub fn start(pc_name: &str, req_tx: UnboundedSender<String>) -> Result<Self> {
        let pair_uuid = GUID::from_u128(derive_pc_ble_uuid_u128(pc_name, "pair"));
        let create_res = GattServiceProvider::CreateAsync(pair_uuid)?.get()?;
        let provider = create_res.ServiceProvider()?;
        let service = provider.Service()?;

        let resp_payload: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
        let rx_buf: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));

        // Request Write Characteristic
        let req_params = GattLocalCharacteristicParameters::new()?;
        req_params.SetCharacteristicProperties(
            GattCharacteristicProperties::Write
                | GattCharacteristicProperties::WriteWithoutResponse,
        )?;
        req_params.SetWriteProtectionLevel(GattProtectionLevel::Plain)?;
        let req_char = service
            .CreateCharacteristicAsync(PAIR_REQ_UUID, &req_params)?
            .get()?
            .Characteristic()?;

        req_char.WriteRequested(&TypedEventHandler::<
            GattLocalCharacteristic,
            GattWriteRequestedEventArgs,
        >::new(move |_sender, args| {
            if let Some(args) = args {
                let deferral = args.GetDeferral()?;
                if let Ok(req) = args.GetRequestAsync()?.get() {
                    let val = req.Value()?;
                    let len = val.Length()? as usize;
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
                                        let _ = req_tx.send(trimmed);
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

        // Response Read Characteristic
        let resp_params = GattLocalCharacteristicParameters::new()?;
        resp_params.SetCharacteristicProperties(GattCharacteristicProperties::Read)?;
        resp_params.SetReadProtectionLevel(GattProtectionLevel::Plain)?;
        let resp_char = service
            .CreateCharacteristicAsync(PAIR_RESP_UUID, &resp_params)?
            .get()?
            .Characteristic()?;

        let resp_store = resp_payload.clone();
        resp_char.ReadRequested(&TypedEventHandler::<
            GattLocalCharacteristic,
            GattReadRequestedEventArgs,
        >::new(move |_sender, args| {
            if let Some(args) = args {
                let deferral = args.GetDeferral()?;
                if let Ok(req) = args.GetRequestAsync()?.get() {
                    let offset = req.Offset()? as usize;
                    let data = resp_store.lock().map(|g| g.clone()).unwrap_or_default();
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

        let adv_params = GattServiceProviderAdvertisingParameters::new()?;
        adv_params.SetIsConnectable(true)?;
        adv_params.SetIsDiscoverable(true)?;
        provider.StartAdvertisingWithParameters(&adv_params)?;

        Ok(Self {
            provider,
            _req_char: req_char,
            _resp_char: resp_char,
            resp_payload,
        })
    }

    pub fn set_response(&self, bytes: Vec<u8>) {
        if let Ok(mut g) = self.resp_payload.lock() {
            *g = bytes;
        }
    }
}

impl Drop for BleGattPairServer {
    fn drop(&mut self) {
        let _ = self.provider.StopAdvertising();
    }
}
