package io.github.yytw21.hellobridge

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        if (action == Intent.ACTION_BOOT_COMPLETED ||
            action == Intent.ACTION_MY_PACKAGE_REPLACED
        ) {
            if (CryptoManager.loadPairedPc(context) != null) {
                WakeCoordinator.registerSystemBleWakeScan(context)
                try {
                    val svc = Intent(context, BridgeForegroundService::class.java)
                    ContextCompat.startForegroundService(context, svc)
                } catch (_: Exception) {
                }
            }
        }
    }
}
