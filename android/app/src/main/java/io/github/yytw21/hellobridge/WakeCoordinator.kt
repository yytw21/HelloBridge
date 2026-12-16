package io.github.yytw21.hellobridge

import android.Manifest
import android.annotation.SuppressLint
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.bluetooth.BluetoothManager
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.ParcelUuid
import android.os.PowerManager
import androidx.core.app.ActivityCompat
import androidx.core.app.NotificationCompat
import org.json.JSONObject
import java.util.concurrent.ConcurrentHashMap

object WakeCoordinator {
    const val CH_SERVICE = "hellobridge_service_silent"
    private const val OLD_CH_SERVICE = "hellobridge_service"
    const val CH_WAKE = "hellobridge_wake"
    const val ACTION_BLE_WAKE = "io.github.yytw21.hellobridge.ACTION_BLE_WAKE"
    private val seenSessions = ConcurrentHashMap.newKeySet<String>()

    fun ensureNotificationChannels(ctx: Context) {
        val nm = ctx.getSystemService(NotificationManager::class.java) ?: return
        try { nm.deleteNotificationChannel(OLD_CH_SERVICE) } catch (_: Exception) {}
        nm.createNotificationChannel(
            NotificationChannel(CH_SERVICE, "HelloBridge 后台监听（静默）", NotificationManager.IMPORTANCE_MIN).apply {
                setShowBadge(false)
                enableLights(false)
                enableVibration(false)
                setSound(null, null)
                lockscreenVisibility = Notification.VISIBILITY_SECRET
            }
        )
        nm.createNotificationChannel(
            NotificationChannel(CH_WAKE, "电脑开机解锁请求", NotificationManager.IMPORTANCE_HIGH).apply {
                lockscreenVisibility = Notification.VISIBILITY_PUBLIC
            }
        )
    }

    @SuppressLint("MissingPermission")
    fun registerSystemBleWakeScan(ctx: Context): Boolean {
        if (ActivityCompat.checkSelfPermission(ctx, Manifest.permission.BLUETOOTH_SCAN)
            != PackageManager.PERMISSION_GRANTED
        ) {
            return false
        }
        val bm = ctx.getSystemService(BluetoothManager::class.java) ?: return false
        val scanner = bm.adapter?.bluetoothLeScanner ?: return false

        val intent = Intent(ctx, BleWakeReceiver::class.java).apply {
            action = ACTION_BLE_WAKE
        }
        val pi = PendingIntent.getBroadcast(
            ctx,
            20261,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
        )
        val unlockUuid = BleGattClient.unlockServiceUuid(ctx) ?: return false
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

        return try {
            scanner.startScan(listOf(filter), settings, pi) == 0
        } catch (_: Exception) {
            false
        }
    }

    fun markSessionSeen(sessionId: String): Boolean {
        return sessionId.isNotEmpty() && seenSessions.add(sessionId)
    }

    fun launchSpeculativeBleUnlock(ctx: Context, bleAddr: String) {
        val info = CryptoManager.loadPairedPc(ctx) ?: return
        ensureNotificationChannels(ctx)

        val pm = ctx.getSystemService(Context.POWER_SERVICE) as PowerManager
        @Suppress("DEPRECATION")
        val wl = pm.newWakeLock(
            PowerManager.SCREEN_BRIGHT_WAKE_LOCK or PowerManager.ACQUIRE_CAUSES_WAKEUP,
            "HelloBridge:Wake"
        )
        wl.acquire(5000)

        val unlockIntent = Intent(ctx, UnlockActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            putExtra("speculative_ble", true)
            putExtra("pc_name", info.pcName)
            putExtra("ble_addr", bleAddr)
        }

        val reqCode = (System.currentTimeMillis() / 1000).toInt()
        val fullScreenPi = PendingIntent.getActivity(
            ctx,
            reqCode,
            unlockIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val notif = NotificationCompat.Builder(ctx, CH_WAKE)
            .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
            .setContentTitle("解锁电脑：${info.pcName}")
            .setContentText("请使用人脸或指纹验证以登录 Windows")
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setCategory(NotificationCompat.CATEGORY_CALL)
            .setFullScreenIntent(fullScreenPi, true)
            .setAutoCancel(true)
            .build()

        val nm = ctx.getSystemService(NotificationManager::class.java)
        nm?.notify(9001, notif)

        try {
            ctx.startActivity(unlockIntent)
        } catch (_: Exception) {
        }
    }

    fun handleIncomingChallenge(ctx: Context, raw: String, peerIp: String, bleAddr: String?) {
        val json = try { JSONObject(raw) } catch (_: Exception) { return }
        if (json.optString("type") != "unlock_challenge") return
        val sessionId = json.optString("session_id")
        if (sessionId.isEmpty() || !seenSessions.add(sessionId)) return

        val info = CryptoManager.loadPairedPc(ctx) ?: return
        val targetDeviceId = json.optString("target_device_id", "")
        if (targetDeviceId.isNotEmpty() && targetDeviceId != info.deviceId) {
            return
        }
        ensureNotificationChannels(ctx)

        val pm = ctx.getSystemService(Context.POWER_SERVICE) as PowerManager
        @Suppress("DEPRECATION")
        val wl = pm.newWakeLock(
            PowerManager.SCREEN_BRIGHT_WAKE_LOCK or PowerManager.ACQUIRE_CAUSES_WAKEUP,
            "HelloBridge:Wake"
        )
        wl.acquire(5000)

        val unlockIntent = Intent(ctx, UnlockActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            putExtra("session_id", sessionId)
            putExtra("pc_name", json.optString("pc_name", info.pcName))
            putExtra("nonce_b64", json.optString("nonce_b64"))
            putExtra("pc_ephemeral_pk_b64", json.optString("pc_ephemeral_pk_b64"))
            putExtra("peer_ip", peerIp)
            putExtra("ble_addr", bleAddr)
        }

        val fullScreenPi = PendingIntent.getActivity(
            ctx,
            sessionId.hashCode(),
            unlockIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val notif = NotificationCompat.Builder(ctx, CH_WAKE)
            .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
            .setContentTitle("解锁电脑：${json.optString("pc_name", info.pcName)}")
            .setContentText("请使用人脸或指纹验证以登录 Windows")
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setCategory(NotificationCompat.CATEGORY_CALL)
            .setFullScreenIntent(fullScreenPi, true)
            .setAutoCancel(true)
            .build()

        val nm = ctx.getSystemService(NotificationManager::class.java)
        nm?.notify(sessionId.hashCode(), notif)

        try {
            ctx.startActivity(unlockIntent)
        } catch (_: Exception) {
        }
    }
}
