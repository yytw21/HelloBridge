package io.github.yytw21.hellobridge

import android.Manifest
import android.annotation.SuppressLint
import android.app.Notification
import android.app.PendingIntent
import android.app.Service
import android.bluetooth.BluetoothManager
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.content.Intent
import android.content.pm.PackageManager
import android.os.IBinder
import androidx.core.app.ActivityCompat
import androidx.core.app.NotificationCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.net.DatagramPacket
import java.net.DatagramSocket

class BridgeForegroundService : Service() {
    companion object {
        private const val NOTIF_ID = 1001
        private const val PRESENCE_COMPANY_ID = 0xFFFF
        private val PRESENCE_MAGIC = "HBP1".toByteArray(Charsets.UTF_8)
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var udpSocket: DatagramSocket? = null
    private var presenceCallback: AdvertiseCallback? = null

    override fun onCreate() {
        super.onCreate()
        WakeCoordinator.ensureNotificationChannels(this)
        startForeground(NOTIF_ID, buildPersistentNotification())
        // Register system-managed BLE PendingIntent hardware filter scan (survives swiping app away)
        WakeCoordinator.registerSystemBleWakeScan(this)
        syncPresenceAdvertising()
        startUdpListener()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        WakeCoordinator.registerSystemBleWakeScan(this)
        syncPresenceAdvertising()
        return START_STICKY
    }

    override fun onDestroy() {
        stopPresenceAdvertising()
        udpSocket?.close()
        scope.cancel()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    @SuppressLint("MissingPermission")
    private fun syncPresenceAdvertising() {
        val enabled = CryptoManager.isProximityEnabled(this)
        val info = CryptoManager.loadPairedPc(this)
        if (!enabled || info == null) {
            stopPresenceAdvertising()
            return
        }
        if (presenceCallback != null) return
        if (ActivityCompat.checkSelfPermission(this, Manifest.permission.BLUETOOTH_ADVERTISE)
            != PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        val bm = getSystemService(BluetoothManager::class.java) ?: return
        val advertiser = bm.adapter?.bluetoothLeAdvertiser ?: return

        val tag = CryptoManager.computePresenceTag(info.pairKey)
        val payload = PRESENCE_MAGIC + tag // 12 bytes total

        val settings = AdvertiseSettings.Builder()
            .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_POWER)
            .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_MEDIUM)
            .setConnectable(false)
            .build()

        val data = AdvertiseData.Builder()
            .setIncludeDeviceName(false)
            .setIncludeTxPowerLevel(false)
            .addManufacturerData(PRESENCE_COMPANY_ID, payload)
            .build()

        val cb = object : AdvertiseCallback() {
            override fun onStartFailure(errorCode: Int) {
                presenceCallback = null
            }
        }
        presenceCallback = cb
        try {
            advertiser.startAdvertising(settings, data, cb)
        } catch (_: Exception) {
            presenceCallback = null
        }
    }

    @SuppressLint("MissingPermission")
    private fun stopPresenceAdvertising() {
        val cb = presenceCallback ?: return
        presenceCallback = null
        if (ActivityCompat.checkSelfPermission(this, Manifest.permission.BLUETOOTH_ADVERTISE)
            != PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        val bm = getSystemService(BluetoothManager::class.java) ?: return
        try {
            bm.adapter?.bluetoothLeAdvertiser?.stopAdvertising(cb)
        } catch (_: Exception) {
        }
    }

    private fun buildPersistentNotification(): Notification {
        val pi = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, WakeCoordinator.CH_SERVICE)
            .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
            .setContentTitle("HelloBridge")
            .setContentText("后台监听已就绪")
            .setContentIntent(pi)
            .setPriority(NotificationCompat.PRIORITY_MIN)
            .setSilent(true)
            .setShowWhen(false)
            .setOngoing(true)
            .build()
    }

    private fun startUdpListener() {
        scope.launch {
            try {
                val sock = DatagramSocket(47832).apply { broadcast = true }
                udpSocket = sock
                val buf = ByteArray(8192)
                while (true) {
                    val pkt = DatagramPacket(buf, buf.size)
                    sock.receive(pkt)
                    val msgStr = String(pkt.data, pkt.offset, pkt.length, Charsets.UTF_8)
                    val peerIp = pkt.address.hostAddress ?: continue
                    WakeCoordinator.handleIncomingChallenge(
                        this@BridgeForegroundService,
                        msgStr,
                        peerIp = peerIp,
                        bleAddr = null
                    )
                }
            } catch (_: Exception) {
            }
        }
    }
}
