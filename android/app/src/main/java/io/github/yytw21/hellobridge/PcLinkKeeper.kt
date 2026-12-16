package io.github.yytw21.hellobridge

import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.content.Context
import android.os.Handler
import android.os.Looper
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.util.UUID

/**
 * Keeps ONE persistent BLE GATT link (autoConnect) to the PC's Control service and subscribes to the
 * wake-notify characteristic. A connected link is not suspended when the screen is off (scans are),
 * so the PC's push arrives within milliseconds. The existing scan / LAN paths stay as fallback.
 */
@SuppressLint("MissingPermission")
class PcLinkKeeper(private val ctx: Context) {
    companion object {
        val NOTIFY_UUID: UUID = UUID.fromString("7e110b01-8890-4a1c-9c3a-000000000022")
        val CHALLENGE_UUID: UUID = UUID.fromString("7e110b01-8890-4a1c-9c3a-000000000023")
        private val CCCD: UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")
        private const val PREFS = "pc_link"
        private const val KEY_ADDR = "addr_v2"
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val main = Handler(Looper.getMainLooper())
    private var gatt: BluetoothGatt? = null
    @Volatile private var stopped = false
    @Volatile private var reading = false

    fun start() {
        stopped = false
        main.postDelayed(heartbeat, 30_000)
        scope.launch { connectLoop() }
    }

    @Volatile private var subscribed = false
    private val heartbeat = object : Runnable {
        override fun run() {
            if (stopped) return
            // Re-write the CCCD periodically: if the PC service restarted, its subscription table is empty
            // but the Android link still looks alive. A failed write => rebuild the link (see onDescriptorWrite).
            val g = gatt
            try { if (g != null && subscribed) subscribe(g) } catch (_: Exception) {}
            main.postDelayed(this, 30_000)
        }
    }

    private fun subscribe(g: BluetoothGatt) {
        val ch = BleGattClient.controlServiceUuid(ctx)?.let { g.getService(it) }?.getCharacteristic(NOTIFY_UUID)
        if (ch == null) { retryLater(forgetAddr = false); return }
        g.setCharacteristicNotification(ch, true)
        val d = ch.getDescriptor(CCCD) ?: return
        g.writeDescriptor(d, android.bluetooth.BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE)
    }

    fun stop() {
        main.removeCallbacks(heartbeat)
        stopped = true
        try { gatt?.disconnect(); gatt?.close() } catch (_: Exception) {}
        gatt = null
        scope.cancel()
    }

    private fun hasBlePerms(): Boolean =
        androidx.core.app.ActivityCompat.checkSelfPermission(ctx, android.Manifest.permission.BLUETOOTH_CONNECT) ==
            android.content.pm.PackageManager.PERMISSION_GRANTED &&
        androidx.core.app.ActivityCompat.checkSelfPermission(ctx, android.Manifest.permission.BLUETOOTH_SCAN) ==
            android.content.pm.PackageManager.PERMISSION_GRANTED

    private suspend fun connectLoop() {
        try { connectLoopInner() } catch (_: Exception) {
            // Never let the optional fast path crash the service; scan/LAN paths remain as fallback.
            if (!stopped) main.postDelayed({ if (!stopped) scope.launch { connectLoop() } }, 30_000)
        }
    }

    private suspend fun connectLoopInner() {
        if (!hasBlePerms()) { main.postDelayed({ if (!stopped) scope.launch { connectLoop() } }, 30_000); return }
        val controlUuid = BleGattClient.controlServiceUuid(ctx) ?: return
        val adapter = ctx.getSystemService(BluetoothManager::class.java)?.adapter ?: return
        val prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        var dev: BluetoothDevice? = prefs.getString(KEY_ADDR, null)?.let {
            try { adapter.getRemoteDevice(it) } catch (_: Exception) { null }
        }
        if (dev == null) {
            dev = try {
                BleGattClient.scanForServiceDevice(ctx, controlUuid, timeoutMs = 15000)
            } catch (_: Exception) { null }
            if (dev != null) prefs.edit().putString(KEY_ADDR, dev.address).apply()
        }
        val target = dev
        if (target == null) {
            // PC not visible yet (e.g. still booting): retry later
            main.postDelayed({ if (!stopped) scope.launch { connectLoop() } }, 20_000)
            return
        }
        main.post { openGatt(target) }
    }

    private fun openGatt(dev: BluetoothDevice) {
        if (stopped) return
        try { gatt?.close() } catch (_: Exception) {}
        gatt = try { dev.connectGatt(ctx, true, cb, BluetoothDevice.TRANSPORT_LE) } catch (_: Exception) { null }
    }

    private fun retryLater(forgetAddr: Boolean) {
        try { gatt?.close() } catch (_: Exception) {}
        gatt = null
        if (forgetAddr) ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().remove(KEY_ADDR).apply()
        if (!stopped) main.postDelayed({ if (!stopped) scope.launch { connectLoop() } }, 5_000)
    }

    private val cb = object : BluetoothGattCallback() {
        override fun onConnectionStateChange(g: BluetoothGatt, status: Int, newState: Int) {
            if (newState == BluetoothProfile.STATE_CONNECTED) {
                try { g.requestConnectionPriority(BluetoothGatt.CONNECTION_PRIORITY_BALANCED) } catch (_: Exception) {}
                if (!g.requestMtu(247)) g.discoverServices()
            } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                subscribed = false
                // autoConnect=true keeps the stack reconnecting by itself; only rebuild on hard errors (e.g. 133)
                if (status == 133) retryLater(forgetAddr = true)
            }
        }

        override fun onMtuChanged(g: BluetoothGatt, mtu: Int, status: Int) { g.discoverServices() }

        override fun onServicesDiscovered(g: BluetoothGatt, status: Int) {
            subscribed = true
            subscribe(g)
        }

        override fun onDescriptorWrite(g: BluetoothGatt, descriptor: android.bluetooth.BluetoothGattDescriptor, status: Int) {
            if (status != BluetoothGatt.GATT_SUCCESS) { subscribed = false; retryLater(forgetAddr = false) }
        }

        override fun onCharacteristicChanged(g: BluetoothGatt, characteristic: BluetoothGattCharacteristic, value: ByteArray) {
            if (characteristic.uuid != NOTIFY_UUID) return
            // The push is the instant wake-up signal (works with screen off, no scan needed). The challenge
            // itself is then fetched over the PC's Unlock service, which the PC starts advertising right after.
            val dev = g.device
            scope.launch {
                for (attempt in 1..4) {
                    if (UnlockActivity.isShowing.get()) return@launch
                    try {
                        val j = BleGattClient.readChallenge(ctx, dev)
                        if (j.contains("unlock_challenge")) {
                            WakeCoordinator.handleIncomingChallenge(ctx, j, "", dev.address)
                            return@launch
                        }
                    } catch (e: Exception) {
                    }
                    kotlinx.coroutines.delay(250)
                }
            }
        }

        override fun onCharacteristicRead(g: BluetoothGatt, characteristic: BluetoothGattCharacteristic, value: ByteArray, status: Int) {
            if (characteristic.uuid != CHALLENGE_UUID || !reading) return
            reading = false
            if (status != BluetoothGatt.GATT_SUCCESS) {
                // Stale handles (PC service restarted) or link problem: fall back to the classic path
                // for THIS wake, and rebuild the link so the next one is fast again.
                val dev = g.device
                scope.launch {
                    try {
                        val j = BleGattClient.readChallenge(ctx, dev)
                        if (j.contains("unlock_challenge")) WakeCoordinator.handleIncomingChallenge(ctx, j, "", dev.address)
                    } catch (_: Exception) {}
                }
                main.post { retryLater(forgetAddr = false) }
                return
            }
            val json = String(value, Charsets.UTF_8)
            if (!json.contains("unlock_challenge")) return
            val addr = g.device.address
            scope.launch { WakeCoordinator.handleIncomingChallenge(ctx, json, peerIp = "", bleAddr = addr) }
        }
    }
}
