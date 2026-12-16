package io.github.yytw21.hellobridge

import android.app.KeyguardManager
import android.bluetooth.BluetoothManager
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import java.io.OutputStreamWriter
import java.net.InetSocketAddress
import java.net.Socket

class UnlockActivity : AppCompatActivity() {

    companion object {
        val isShowing = java.util.concurrent.atomic.AtomicBoolean(false)
        @Volatile var lastFinishedMs: Long = 0L
    }

    private data class ChallengeData(
        val sessionId: String,
        val nonceB64: String,
        val pcEphPkB64: String,
        val gattSession: BleGattClient.GattSession?
    )

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var openSession: BleGattClient.GattSession? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        isShowing.set(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) {
            setShowWhenLocked(true)
            setTurnScreenOn(true)
        } else {
            @Suppress("DEPRECATION")
            window.addFlags(
                WindowManager.LayoutParams.FLAG_SHOW_WHEN_LOCKED or
                    WindowManager.LayoutParams.FLAG_TURN_SCREEN_ON
            )
        }

        val km = getSystemService(KeyguardManager::class.java)
        if (km?.isKeyguardLocked == true) {
            km.requestDismissKeyguard(this, null)
        }

        val info = CryptoManager.loadPairedPc(this) ?: return dismissSilently()
        val isSpeculativeBle = intent.getBooleanExtra("speculative_ble", false)
        val pcName = intent.getStringExtra("pc_name") ?: info.pcName
        val peerIp = intent.getStringExtra("peer_ip")
        val bleAddr = intent.getStringExtra("ble_addr")

        val challengeDeferred = CompletableDeferred<ChallengeData>()
        var promptRef: BiometricPrompt? = null

        if (isSpeculativeBle) {
            // Parallel background BLE GATT session: connect & read challenge WHILE user is doing Face/Fingerprint!
            scope.launch {
                try {
                    val bm = getSystemService(BluetoothManager::class.java)
                    val adapter = bm?.adapter ?: throw RuntimeException("No BT adapter")
                    val dev = if (!bleAddr.isNullOrBlank()) {
                        adapter.getRemoteDevice(bleAddr)
                    } else {
                        BleGattClient.scanForServiceDevice(
                            this@UnlockActivity,
                            BleGattClient.deriveServiceUuid(info.pcName, "unlock"),
                            timeoutMs = 4000
                        )
                    }
                    val sess = BleGattClient.openSession(this@UnlockActivity, dev)
                    openSession = sess
                    val raw = sess.readCharacteristic(
                        BleGattClient.deriveServiceUuid(info.pcName, "unlock"),
                        BleGattClient.CHALLENGE_CHAR_UUID
                    )
                    val json = JSONObject(raw)
                    if (json.optString("type") != "unlock_challenge") {
                        sess.close()
                        openSession = null
                        runOnUiThread {
                            promptRef?.cancelAuthentication()
                            dismissSilently()
                        }
                        return@launch
                    }
                    val targetId = json.optString("target_device_id", "")
                    val sessId = json.optString("session_id", "")
                    if ((targetId.isNotEmpty() && targetId != info.deviceId) ||
                        !WakeCoordinator.markSessionSeen(sessId)
                    ) {
                        sess.close()
                        openSession = null
                        runOnUiThread {
                            promptRef?.cancelAuthentication()
                            dismissSilently()
                        }
                        return@launch
                    }
                    challengeDeferred.complete(
                        ChallengeData(
                            sessionId = sessId,
                            nonceB64 = json.getString("nonce_b64"),
                            pcEphPkB64 = json.getString("pc_ephemeral_pk_b64"),
                            gattSession = sess
                        )
                    )
                } catch (e: Exception) {
                    if (!challengeDeferred.isCompleted) {
                        challengeDeferred.completeExceptionally(e)
                    }
                }
            }
        } else {
            val sessionId = intent.getStringExtra("session_id") ?: return dismissSilently()
            val nonceB64 = intent.getStringExtra("nonce_b64") ?: return dismissSilently()
            val pcEphPkB64 = intent.getStringExtra("pc_ephemeral_pk_b64") ?: return dismissSilently()
            challengeDeferred.complete(ChallengeData(sessionId, nonceB64, pcEphPkB64, null))
        }

        val executor = ContextCompat.getMainExecutor(this)
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                super.onAuthenticationSucceeded(result)
                val cipher = result.cryptoObject?.cipher
                scope.launch {
                    try {
                        val ch = withTimeout(6000) { challengeDeferred.await() }
                        val json = CryptoManager.buildUnlockResponseJson(
                            info, ch.sessionId, ch.nonceB64, ch.pcEphPkB64, cipher
                        )
                        if (ch.gattSession != null) {
                            // Reuse the already-open BLE GATT session: zero reconnect delay!
                            try {
                                val data = (json.trimEnd('\n') + "\n").toByteArray(Charsets.UTF_8)
                                ch.gattSession.writeChunked(
                                    BleGattClient.deriveServiceUuid(info.pcName, "unlock"),
                                    BleGattClient.RESPONSE_CHAR_UUID,
                                    data
                                )
                            } catch (_: Exception) {
                                sendToPc(info, peerIp, bleAddr, json)
                            } finally {
                                ch.gattSession.close()
                                openSession = null
                            }
                        } else {
                            sendToPc(info, peerIp, bleAddr, json)
                        }
                    } catch (_: Exception) {
                        openSession?.close()
                        openSession = null
                    }
                    runOnUiThread { dismissSilently() }
                }
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                super.onAuthenticationError(errorCode, errString)
                scope.launch {
                    try {
                        if (challengeDeferred.isCompleted) {
                            val ch = challengeDeferred.await()
                            sendError(info, peerIp, bleAddr, ch.sessionId, errString.toString(), ch.gattSession)
                        }
                    } catch (_: Exception) {
                    } finally {
                        openSession?.close()
                        openSession = null
                    }
                    runOnUiThread { dismissSilently() }
                }
            }
        }

        val prompt = BiometricPrompt(this, executor, callback)
        promptRef = prompt
        val strongCipher = CryptoManager.getDecryptCipherForStrongBio(info)

        if (strongCipher != null) {
            val promptInfo = BiometricPrompt.PromptInfo.Builder()
                .setTitle("解锁电脑：$pcName")
                .setSubtitle("请使用人脸或指纹完成身份验证")
                .setNegativeButtonText("取消")
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .build()
            prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(strongCipher))
        } else {
            val promptInfo = BiometricPrompt.PromptInfo.Builder()
                .setTitle("解锁电脑：$pcName")
                .setSubtitle("请使用人脸或指纹完成身份验证")
                .setNegativeButtonText("取消")
                .setAllowedAuthenticators(
                    BiometricManager.Authenticators.BIOMETRIC_STRONG or
                        BiometricManager.Authenticators.BIOMETRIC_WEAK
                )
                .build()
            prompt.authenticate(promptInfo)
        }
    }

    private fun dismissSilently() {
        val nm = getSystemService(android.app.NotificationManager::class.java)
        nm?.cancel(9001)
        intent.getStringExtra("session_id")?.let { nm?.cancel(it.hashCode()) }
        lastFinishedMs = System.currentTimeMillis()
        isShowing.set(false)
        moveTaskToBack(true)
        finishAndRemoveTask()
    }

    override fun onDestroy() {
        lastFinishedMs = System.currentTimeMillis()
        isShowing.set(false)
        openSession?.close()
        openSession = null
        scope.cancel()
        super.onDestroy()
    }

    private suspend fun sendError(
        info: CryptoManager.PairedPcInfo,
        peerIp: String?,
        bleAddr: String?,
        sessionId: String,
        msg: String,
        existingSession: BleGattClient.GattSession?
    ) {
        val errJson = JSONObject().apply {
            put("type", "unlock_response")
            put("session_id", sessionId)
            put("device_id", info.deviceId)
            put("phone_ephemeral_pk_b64", "")
            put("nonce_gcm_b64", "")
            put("ciphertext_b64", "")
            put("error", msg)
        }.toString()
        if (existingSession != null) {
            try {
                val data = (errJson.trimEnd('\n') + "\n").toByteArray(Charsets.UTF_8)
                existingSession.writeChunked(
                    BleGattClient.deriveServiceUuid(info.pcName, "unlock"),
                    BleGattClient.RESPONSE_CHAR_UUID,
                    data
                )
                return
            } catch (_: Exception) {
            }
        }
        sendToPc(info, peerIp, bleAddr, errJson)
    }

    private suspend fun sendToPc(
        info: CryptoManager.PairedPcInfo,
        peerIp: String?,
        bleAddr: String?,
        jsonLine: String
    ) {
        coroutineScope {
            val done = CompletableDeferred<Unit>()

            val lanJob = launch(Dispatchers.IO) {
                val candidates = linkedSetOf<String>()
                if (!peerIp.isNullOrBlank()) candidates.add(peerIp)
                candidates.addAll(info.pcIps)
                for (ip in candidates) {
                    if (done.isCompleted) return@launch
                    try {
                        Socket().use { sock ->
                            sock.connect(InetSocketAddress(ip, info.pcPort), 800)
                            val w = OutputStreamWriter(sock.getOutputStream(), Charsets.UTF_8)
                            w.write(jsonLine)
                            w.write("\n")
                            w.flush()
                            done.complete(Unit)
                            return@launch
                        }
                    } catch (_: Exception) {
                    }
                }
            }

            val bleJob = launch(Dispatchers.IO) {
                try {
                    val bm = getSystemService(BluetoothManager::class.java)
                    val adapter = bm?.adapter ?: return@launch
                    val dev = if (!bleAddr.isNullOrBlank()) {
                        adapter.getRemoteDevice(bleAddr)
                    } else {
                        BleGattClient.scanForServiceDevice(
                            this@UnlockActivity,
                            BleGattClient.deriveServiceUuid(info.pcName, "unlock"),
                            timeoutMs = 3000
                        )
                    }
                    if (done.isCompleted) return@launch
                    BleGattClient.writeUnlockResponse(this@UnlockActivity, dev, jsonLine)
                    done.complete(Unit)
                } catch (_: Exception) {
                }
            }

            try {
                withTimeout(5000) {
                    val bothDone = launch {
                        lanJob.join()
                        bleJob.join()
                        if (!done.isCompleted) done.complete(Unit)
                    }
                    done.await()
                    bothDone.cancel()
                }
            } catch (_: Exception) {
            } finally {
                lanJob.cancel()
                bleJob.cancel()
            }
        }
    }
}
