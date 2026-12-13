package io.github.yytw21.hellobridge

import android.app.Notification
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.os.IBinder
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
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var udpSocket: DatagramSocket? = null

    override fun onCreate() {
        super.onCreate()
        WakeCoordinator.ensureNotificationChannels(this)
        startForeground(NOTIF_ID, buildPersistentNotification())
        // Register system-managed BLE PendingIntent hardware filter scan (survives swiping app away)
        WakeCoordinator.registerSystemBleWakeScan(this)
        startUdpListener()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        WakeCoordinator.registerSystemBleWakeScan(this)
        return START_STICKY
    }

    override fun onDestroy() {
        udpSocket?.close()
        scope.cancel()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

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
