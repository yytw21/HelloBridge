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
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Intent
import android.content.pm.PackageManager
import android.os.IBinder
import android.os.ParcelUuid
import androidx.core.app.ActivityCompat
import androidx.core.app.NotificationCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.util.concurrent.atomic.AtomicBoolean

class BridgeForegroundService : Service() {
    companion object {
        private const val NOTIF_ID = 1001
        private const val PRESENCE_COMPANY_ID = 0xFFFF
        private val PRESENCE_MAGIC = "HBP1".toByteArray(Charsets.UTF_8)
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var udpSocket: DatagramSocket? = null
    private var presenceCallback: AdvertiseCallback? = null
    private var unlockScanCallback: ScanCallback? = null
    private var pcLink: PcLinkKeeper? = null
    private val bleConnecting = AtomicBoolean(false)
    @Volatile private var lastBlePollMs: Long = 0L

    override fun onCreate() {
        super.onCreate()
        WakeCoordinator.ensureNotificationChannels(this)
        startForeground(NOTIF_ID, buildPersistentNotification())
        // 1. System-managed PendingIntent hardware filter scan (backup if process dies)
        WakeCoordinator.registerSystemBleWakeScan(this)
        // 2. Direct in-process hardware-filtered BLE ScanCallback (reliably fires with screen OFF!)
        startInProcessUnlockScan()
        syncPresenceAdvertising()
        startUdpListener()
        pcLink = PcLinkKeeper(applicationContext).also { it.start() }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        WakeCoordinator.registerSystemBleWakeScan(this)
        startInProcessUnlockScan()
        syncPresenceAdvertising()
        return START_STICKY
    }

    override fun onDestroy() {
        pcLink?.stop()
        stopInProcessUnlockScan()
        stopPresenceAdvertising()
        udpSocket?.close()
        scope.cancel()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    @SuppressLint("MissingPermission")
    private fun startInProcessUnlockScan() {
        if (unlockScanCallback != null) return
        if (ActivityCompat.checkSelfPermission(this, Manifest.permission.BLUETOOTH_SCAN)
            != PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        val bm = getSystemService(BluetoothManager::class.java) ?: return
        val scanner = bm.adapter?.bluetoothLeScanner ?: return

        val unlockUuid = BleGattClient.unlockServiceUuid(this) ?: return
        val filter = ScanFilter.Builder()
            .setServiceUuid(ParcelUuid(unlockUuid))
            .build()
        val settings = ScanSettings.Builder()
            // LOW_LATENCY + FIRST_MATCH: popup ~0.5s after advertising starts (LOW_POWER could take up to ~5s).
            // NOTE: on HyperOS/Android 17 the BT stack suspends ALL app scans after the screen has been off
            // for a while (measured), so this does not help once suspended.
            .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
            .setCallbackType(ScanSettings.CALLBACK_TYPE_FIRST_MATCH or ScanSettings.CALLBACK_TYPE_MATCH_LOST)
            .setMatchMode(ScanSettings.MATCH_MODE_AGGRESSIVE)
            .setNumOfMatches(ScanSettings.MATCH_NUM_ONE_ADVERTISEMENT)
            .setReportDelay(0)
            .build()

        val cb = object : ScanCallback() {
            override fun onScanResult(callbackType: Int, result: ScanResult?) {
                if (callbackType == ScanSettings.CALLBACK_TYPE_MATCH_LOST) return
                val dev = result?.device ?: return
                val now = System.currentTimeMillis()
                if (UnlockActivity.isShowing.get()) return
                if (now - UnlockActivity.lastFinishedMs < 6_000) return
                if (now - lastBlePollMs < 2_500) return
                if (!bleConnecting.compareAndSet(false, true)) return
                lastBlePollMs = now

                scope.launch {
                    try {
                        val challengeJson = BleGattClient.readChallenge(this@BridgeForegroundService, dev)
                        if (challengeJson.contains("unlock_challenge")) {
                            WakeCoordinator.handleIncomingChallenge(
                                this@BridgeForegroundService,
                                challengeJson,
                                peerIp = "",
                                bleAddr = dev.address
                            )
                        }
                    } catch (_: Exception) {
                    } finally {
                        bleConnecting.set(false)
                    }
                }
            }
        }
        unlockScanCallback = cb
        try {
            scanner.startScan(listOf(filter), settings, cb)
        } catch (_: Exception) {
            unlockScanCallback = null
        }
    }

    @SuppressLint("MissingPermission")
    private fun stopInProcessUnlockScan() {
        val cb = unlockScanCallback ?: return
        unlockScanCallback = null
        if (ActivityCompat.checkSelfPermission(this, Manifest.permission.BLUETOOTH_SCAN)
            != PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        val bm = getSystemService(BluetoothManager::class.java) ?: return
        try {
            bm.adapter?.bluetoothLeScanner?.stopScan(cb)
        } catch (_: Exception) {
        }
    }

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
            .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_BALANCED)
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
