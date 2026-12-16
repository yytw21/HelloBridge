package io.github.yytw21.hellobridge

import android.bluetooth.le.BluetoothLeScanner
import android.bluetooth.le.ScanResult
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Triggered directly by Android's system Bluetooth stack via PendingIntent BLE hardware filter
 * even when the HelloBridge app is not running.
 * Always reads and validates the BLE GATT challenge (type == unlock_challenge, target_device_id
 * matches this phone, and session_id not yet seen) BEFORE waking the screen or showing BiometricPrompt.
 */
class BleWakeReceiver : BroadcastReceiver() {
    companion object {
        @Volatile private var lastPollMs: Long = 0L
        private val polling = AtomicBoolean(false)
    }

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != WakeCoordinator.ACTION_BLE_WAKE) return
        if (intent.getIntExtra(BluetoothLeScanner.EXTRA_CALLBACK_TYPE, -1) == 4) return // MATCH_LOST
        val results = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableArrayListExtra(
                BluetoothLeScanner.EXTRA_LIST_SCAN_RESULT,
                ScanResult::class.java
            )
        } else {
            @Suppress("DEPRECATION")
            intent.getParcelableArrayListExtra(BluetoothLeScanner.EXTRA_LIST_SCAN_RESULT)
        } ?: return
        val dev = results.firstOrNull()?.device ?: return

        val now = System.currentTimeMillis()
        if (UnlockActivity.isShowing.get()) return
        if (now - UnlockActivity.lastFinishedMs < 6_000) return
        if (now - lastPollMs < 3_000) return
        if (!polling.compareAndSet(false, true)) return
        lastPollMs = now

        val appCtx = context.applicationContext
        if (CryptoManager.loadPairedPc(appCtx) == null) {
            polling.set(false)
            return
        }

        val pendingResult = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try {
                val challengeJson = BleGattClient.readChallenge(appCtx, dev)
                if (challengeJson.contains("unlock_challenge")) {
                    WakeCoordinator.handleIncomingChallenge(appCtx, challengeJson, "", dev.address)
                }
            } catch (_: Exception) {
            } finally {
                polling.set(false)
                pendingResult.finish()
            }
        }
    }
}
