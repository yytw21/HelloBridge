package io.github.yytw21.hellobridge

import android.companion.AssociationInfo
import android.companion.CompanionDeviceService
import android.content.Intent
import androidx.core.content.ContextCompat

/**
 * System-bound CompanionDeviceService giving HelloBridge OS-level Bluetooth companion
 * background & wake privileges on Android 13+ (including Xiaomi HyperOS & OPPO ColorOS).
 */
class HelloBridgeCompanionService : CompanionDeviceService() {
    override fun onDeviceAppeared(associationInfo: AssociationInfo) {
        super.onDeviceAppeared(associationInfo)
        WakeCoordinator.registerSystemBleWakeScan(this)
        try {
            val svc = Intent(this, BridgeForegroundService::class.java)
            ContextCompat.startForegroundService(this, svc)
        } catch (_: Exception) {
        }
    }

    override fun onDeviceDisappeared(associationInfo: AssociationInfo) {
        super.onDeviceDisappeared(associationInfo)
    }
}
