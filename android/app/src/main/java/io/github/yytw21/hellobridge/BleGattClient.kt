package io.github.yytw21.hellobridge

import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.os.Handler
import android.os.Looper
import android.os.ParcelUuid
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.delay
import kotlinx.coroutines.withTimeout
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean

@SuppressLint("MissingPermission")
object BleGattClient {
    // Service UUIDs are derived per PC (see deriveServiceUuid) so a phone only ever sees/binds the
    // PC it was paired with. Characteristic UUIDs stay fixed: they only exist inside that service.
    val CHALLENGE_CHAR_UUID: UUID = UUID.fromString("7e110b01-8890-4a1c-9c3a-000000000002")
    val RESPONSE_CHAR_UUID: UUID = UUID.fromString("7e110b01-8890-4a1c-9c3a-000000000003")

    val PAIR_REQ_CHAR_UUID: UUID = UUID.fromString("7e110b01-8890-4a1c-9c3a-000000000011")
    val PAIR_RESP_CHAR_UUID: UUID = UUID.fromString("7e110b01-8890-4a1c-9c3a-000000000012")

    val CONTROL_CHAR_UUID: UUID = UUID.fromString("7e110b01-8890-4a1c-9c3a-000000000021")

    /**
     * Must match `hellobridge_proto::derive_pc_ble_uuid_u128` on the PC byte for byte:
     * SHA-256("HelloBridge-BLE-UUID-v2|" + role + "|" + ascii_upper(trim(pcName))),
     * bytes 0..4 = 7e 11 0b 02, bytes 4..16 = digest[0..12], then RFC 4122 v4 / variant bits.
     */
    fun deriveServiceUuid(pcName: String, role: String): UUID {
        // Rust uses to_ascii_uppercase(): only a-z change, non-ASCII bytes are kept as-is.
        val upper = String(pcName.trim().map { if (it in 'a'..'z') it - 32 else it }.toCharArray())
        val md = java.security.MessageDigest.getInstance("SHA-256")
        md.update("HelloBridge-BLE-UUID-v2|".toByteArray(Charsets.UTF_8))
        md.update(role.toByteArray(Charsets.UTF_8))
        md.update("|".toByteArray(Charsets.UTF_8))
        md.update(upper.toByteArray(Charsets.UTF_8))
        val digest = md.digest()
        val b = ByteArray(16)
        b[0] = 0x7e; b[1] = 0x11; b[2] = 0x0b; b[3] = 0x02
        System.arraycopy(digest, 0, b, 4, 12)
        b[6] = ((b[6].toInt() and 0x0f) or 0x40).toByte()
        b[8] = ((b[8].toInt() and 0x3f) or 0x80).toByte()
        val bb = java.nio.ByteBuffer.wrap(b)
        return UUID(bb.long, bb.long)
    }

    fun pairServiceUuid(pcName: String): UUID = deriveServiceUuid(pcName, "pair")

    /** Unlock service UUID of the paired PC, or null when no PC is paired. */
    fun unlockServiceUuid(ctx: Context): UUID? =
        CryptoManager.loadPairedPc(ctx)?.pcName?.let { deriveServiceUuid(it, "unlock") }

    /** Control service UUID of the paired PC, or null when no PC is paired. */
    fun controlServiceUuid(ctx: Context): UUID? =
        CryptoManager.loadPairedPc(ctx)?.pcName?.let { deriveServiceUuid(it, "control") }

    private fun requireUnlockUuid(ctx: Context): UUID =
        unlockServiceUuid(ctx) ?: throw RuntimeException("尚未配对电脑")

    private fun requireControlUuid(ctx: Context): UUID =
        controlServiceUuid(ctx) ?: throw RuntimeException("尚未配对电脑")

    suspend fun scanForServiceDevice(
        ctx: Context,
        serviceUuid: UUID,
        fallbackMac: String? = null,
        timeoutMs: Long = 8000
    ): BluetoothDevice {
        val bm = ctx.getSystemService(BluetoothManager::class.java)
            ?: throw RuntimeException("蓝牙管理器不可用")
        val adapter = bm.adapter ?: throw RuntimeException("请先开启手机蓝牙")
        val scanner = adapter.bluetoothLeScanner
            ?: throw RuntimeException("蓝牙扫描器不可用，请确认蓝牙已开启")

        val found = CompletableDeferred<BluetoothDevice>()
        val cb = object : ScanCallback() {
            override fun onScanResult(callbackType: Int, result: ScanResult?) {
                val dev = result?.device ?: return
                val uuids = result.scanRecord?.serviceUuids
                val uuidMatch = uuids?.any { it.uuid == serviceUuid } == true
                val macMatch = !fallbackMac.isNullOrBlank() &&
                    dev.address.equals(fallbackMac, ignoreCase = true)
                if ((uuidMatch || macMatch) && !found.isCompleted) {
                    found.complete(dev)
                }
            }
        }
        val filters = mutableListOf(
            ScanFilter.Builder().setServiceUuid(ParcelUuid(serviceUuid)).build()
        )
        if (!fallbackMac.isNullOrBlank()) {
            try {
                filters.add(ScanFilter.Builder().setDeviceAddress(fallbackMac.uppercase()).build())
            } catch (_: Exception) {
            }
        }
        val settings = ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build()
        scanner.startScan(filters, settings, cb)
        return try {
            withTimeout(timeoutMs) { found.await() }
        } catch (e: Exception) {
            // If scan filter missed 128-bit UUID but we know PC's exact BLE MAC from QR, connect directly!
            if (!fallbackMac.isNullOrBlank()) {
                adapter.getRemoteDevice(fallbackMac.uppercase())
            } else {
                throw RuntimeException("未扫描到电脑蓝牙广播（请确认电脑蓝牙已开启）")
            }
        } finally {
            try { scanner.stopScan(cb) } catch (_: Exception) {}
        }
    }

    suspend fun openSession(ctx: Context, device: BluetoothDevice): GattSession {
        return connectAndDiscover(ctx, device)
    }

    suspend fun readChallenge(ctx: Context, device: BluetoothDevice): String {
        val session = connectAndDiscover(ctx, device)
        try {
            return session.readCharacteristic(requireUnlockUuid(ctx), CHALLENGE_CHAR_UUID)
        } finally {
            session.close()
        }
    }

    suspend fun writeUnlockResponse(ctx: Context, device: BluetoothDevice, jsonLine: String) {
        val session = connectAndDiscover(ctx, device)
        try {
            val data = (jsonLine.trimEnd('\n') + "\n").toByteArray(Charsets.UTF_8)
            session.writeChunked(requireUnlockUuid(ctx), RESPONSE_CHAR_UUID, data)
        } finally {
            session.close()
        }
    }

    suspend fun sendControlOverBle(ctx: Context, jsonLine: String, knownBleMac: String? = null) {
        val bm = ctx.getSystemService(BluetoothManager::class.java)
        val adapter = bm?.adapter
        val data = (jsonLine.trimEnd('\n') + "\n").toByteArray(Charsets.UTF_8)
        val controlUuid = requireControlUuid(ctx)

        if (!knownBleMac.isNullOrBlank() && adapter != null) {
            try {
                val dev = adapter.getRemoteDevice(knownBleMac)
                val session = connectAndDiscover(ctx, dev)
                try {
                    session.writeChunked(controlUuid, CONTROL_CHAR_UUID, data)
                    return
                } finally {
                    session.close()
                }
            } catch (_: Exception) {
                // Fall back to scanning the paired PC's Control service
            }
        }

        val dev = scanForServiceDevice(ctx, controlUuid, timeoutMs = 8000)
        val session = connectAndDiscover(ctx, dev)
        try {
            session.writeChunked(controlUuid, CONTROL_CHAR_UUID, data)
        } finally {
            session.close()
        }
    }

    suspend fun pairOverBle(ctx: Context, pcName: String, pairReqJson: String, pcBleAddr: String?): String {
        val pairUuid = pairServiceUuid(pcName)
        // Note: Do NOT pass public hardware BD_ADDR as fallbackMac here because Windows BLE
        // advertises using a Resolvable Private Random MAC (RPA); connecting to the public
        // MAC over TRANSPORT_LE hangs 12000ms. Instead scan exclusively for this PC's pair service UUID.
        val dev = try {
            scanForServiceDevice(ctx, pairUuid, fallbackMac = null, timeoutMs = 10000)
        } catch (_: Exception) {
            throw RuntimeException("未搜到电脑蓝牙配对广播（请确认电脑蓝牙已开且靠近手机，或让手机连上与电脑相同的 Wi-Fi）")
        }
        val session = connectAndDiscover(ctx, dev)
        try {
            val data = (pairReqJson.trimEnd('\n') + "\n").toByteArray(Charsets.UTF_8)
            session.writeChunked(pairUuid, PAIR_REQ_CHAR_UUID, data)
            // Wait up to 45s for the user to inspect and confirm the device popup on PC
            repeat(150) {
                delay(300)
                val resp = session.readCharacteristic(pairUuid, PAIR_RESP_CHAR_UUID)
                if (resp.isNotBlank() && resp.startsWith("{")) {
                    return resp
                }
            }
            throw RuntimeException("蓝牙配对等待电脑响应超时")
        } finally {
            session.close()
        }
    }

    private suspend fun connectAndDiscover(ctx: Context, device: BluetoothDevice): GattSession {
        val ready = CompletableDeferred<GattSession>()
        val mainHandler = Handler(Looper.getMainLooper())
        val discoverStarted = AtomicBoolean(false)
        var negotiatedMtu = 23

        val readHolder = arrayOfNulls<CompletableDeferred<ByteArray>>(1)
        val writeHolder = arrayOfNulls<CompletableDeferred<Int>>(1)

        fun triggerDiscover(gatt: BluetoothGatt) {
            if (discoverStarted.compareAndSet(false, true)) {
                gatt.discoverServices()
            }
        }

        val cb = object : BluetoothGattCallback() {
            override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) {
                if (newState == BluetoothProfile.STATE_CONNECTED) {
                    val requested = try { gatt.requestMtu(512) } catch (_: Exception) { false }
                    if (!requested) {
                        triggerDiscover(gatt)
                    } else {
                        // Android 14+ may skip onMtuChanged if MTU is already negotiated; fallback after 350ms.
                        mainHandler.postDelayed({ triggerDiscover(gatt) }, 350)
                    }
                } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                    if (!ready.isCompleted) {
                        ready.completeExceptionally(RuntimeException("BLE 连接断开 (status=$status)"))
                    }
                    readHolder[0]?.completeExceptionally(RuntimeException("BLE 已断开"))
                    writeHolder[0]?.completeExceptionally(RuntimeException("BLE 已断开"))
                }
            }

            override fun onMtuChanged(gatt: BluetoothGatt, mtu: Int, status: Int) {
                if (status == BluetoothGatt.GATT_SUCCESS && mtu > 23) {
                    negotiatedMtu = mtu
                }
                triggerDiscover(gatt)
            }

            override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) {
                if (status == BluetoothGatt.GATT_SUCCESS) {
                    if (!ready.isCompleted) {
                        ready.complete(GattSession(gatt, negotiatedMtu, readHolder, writeHolder))
                    }
                } else if (!ready.isCompleted) {
                    ready.completeExceptionally(RuntimeException("BLE 服务发现失败 (status=$status)"))
                }
            }

            override fun onCharacteristicRead(
                gatt: BluetoothGatt,
                characteristic: BluetoothGattCharacteristic,
                value: ByteArray,
                status: Int
            ) {
                val def = readHolder[0] ?: return
                if (status == BluetoothGatt.GATT_SUCCESS) {
                    def.complete(value)
                } else {
                    def.completeExceptionally(RuntimeException("BLE 读取失败 (status=$status)"))
                }
            }

            override fun onCharacteristicWrite(
                gatt: BluetoothGatt,
                characteristic: BluetoothGattCharacteristic,
                status: Int
            ) {
                writeHolder[0]?.complete(status)
            }
        }

        val gatt = device.connectGatt(ctx, false, cb, BluetoothDevice.TRANSPORT_LE)
        return try {
            withTimeout(12000) { ready.await() }
        } catch (e: Exception) {
            try { gatt?.close() } catch (_: Exception) {}
            throw e
        }
    }

    class GattSession(
        private val gatt: BluetoothGatt,
        private val mtu: Int,
        private val readHolder: Array<CompletableDeferred<ByteArray>?>,
        private val writeHolder: Array<CompletableDeferred<Int>?>
    ) {
        suspend fun readCharacteristic(serviceUuid: UUID, charUuid: UUID): String {
            val svc = gatt.getService(serviceUuid)
                ?: throw RuntimeException("未找到 BLE 服务 $serviceUuid")
            val ch = svc.getCharacteristic(charUuid)
                ?: throw RuntimeException("未找到 BLE 特征 $charUuid")
            val def = CompletableDeferred<ByteArray>()
            readHolder[0] = def
            if (!gatt.readCharacteristic(ch)) {
                throw RuntimeException("发起 BLE 读取失败")
            }
            val bytes = withTimeout(5000) { def.await() }
            return String(bytes, Charsets.UTF_8)
        }

        suspend fun writeChunked(serviceUuid: UUID, charUuid: UUID, data: ByteArray) {
            val svc = gatt.getService(serviceUuid)
                ?: throw RuntimeException("未找到 BLE 服务 $serviceUuid")
            val ch = svc.getCharacteristic(charUuid)
                ?: throw RuntimeException("未找到 BLE 特征 $charUuid")
            val chunkSize = maxOf(20, minOf(mtu - 3, 240))
            var offset = 0
            while (offset < data.size) {
                val end = minOf(offset + chunkSize, data.size)
                val slice = data.copyOfRange(offset, end)
                val def = CompletableDeferred<Int>()
                writeHolder[0] = def
                val rc = gatt.writeCharacteristic(
                    ch,
                    slice,
                    BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
                )
                if (rc != android.bluetooth.BluetoothStatusCodes.SUCCESS) {
                    throw RuntimeException("发起 BLE 写入失败 (code=$rc)")
                }
                val st = withTimeout(5000) { def.await() }
                if (st != BluetoothGatt.GATT_SUCCESS) {
                    throw RuntimeException("BLE 写入返回失败 (status=$st)")
                }
                offset = end
            }
        }

        fun close() {
            try { gatt.disconnect() } catch (_: Exception) {}
            try { gatt.close() } catch (_: Exception) {}
        }
    }
}
