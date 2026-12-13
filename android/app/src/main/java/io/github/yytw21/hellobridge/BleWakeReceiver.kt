package io.github.yytw21.hellobridge

import android.bluetooth.le.BluetoothLeScanner
import android.bluetooth.le.ScanResult
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build

/**
 * Triggered directly by Android's system Bluetooth stack via PendingIntent BLE hardware filter
 * even when the HelloBridge app is not running.
 * Immediately launches UnlockActivity (0ms wait) so Face/Fingerprint pops up while BLE GATT
 * reads the challenge in parallel in the background!
 */
class BleWakeReceiver : BroadcastReceiver() {
    companion object {
        @Volatile private var lastTriggerMs: Long = 0L
    }

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != WakeCoordinator.ACTION_BLE_WAKE) return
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
        // Never pop up again while UnlockActivity is already visible or within 15s cooldown after an attempt
        if (UnlockActivity.isShowing.get()) return
        if (now - UnlockActivity.lastFinishedMs < 15_000) return
        if (now - lastTriggerMs < 15_000) return
        lastTriggerMs = now

        val appCtx = context.applicationContext
        if (CryptoManager.loadPairedPc(appCtx) == null) return

        // Speculative parallel wake: pop up BiometricPrompt immediately while UnlockActivity reads BLE GATT challenge!
        WakeCoordinator.launchSpeculativeBleUnlock(appCtx, dev.address)
    }
}
