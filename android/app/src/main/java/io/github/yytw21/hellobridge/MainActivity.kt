package io.github.yytw21.hellobridge

import android.Manifest
import android.bluetooth.le.ScanFilter
import android.companion.AssociationInfo
import android.companion.AssociationRequest
import android.companion.BluetoothLeDeviceFilter
import android.companion.CompanionDeviceManager
import android.content.Intent
import android.content.IntentSender
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.ParcelUuid
import android.provider.Settings
import android.text.InputType
import android.util.Base64
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import androidx.activity.result.IntentSenderRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.InetSocketAddress
import java.net.Socket

class MainActivity : AppCompatActivity() {

    private lateinit var tvStatus: TextView
    private lateinit var tvLog: TextView
    private lateinit var etPairJson: EditText

    private val permLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { results ->
        log("Permissions: $results")
    }

    private val qrLauncher = registerForActivityResult(ScanContract()) { result ->
        val contents = result.contents
        if (contents.isNullOrBlank()) {
            log("已取消扫码")
        } else {
            etPairJson.setText(contents)
            promptPcPasswordAndPair(contents)
        }
    }

    private val companionLauncher = registerForActivityResult(
        ActivityResultContracts.StartIntentSenderForResult()
    ) { res ->
        if (res.resultCode == RESULT_OK) {
            val cdm = getSystemService(CompanionDeviceManager::class.java)
            val assoc = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                res.data?.getParcelableExtra(
                    CompanionDeviceManager.EXTRA_ASSOCIATION,
                    AssociationInfo::class.java
                )
            } else {
                null
            }
            val mac = assoc?.deviceMacAddress?.toString()
            if (mac != null && cdm != null) {
                try {
                    cdm.startObservingDevicePresence(mac)
                } catch (_: Exception) {
                }
            }
            log("系统蓝牙伴侣设备绑定成功！已启用系统级双重保活 (${mac ?: "已关联"})")
            android.widget.Toast.makeText(this, "系统蓝牙伴侣绑定成功！双重保活已生效", android.widget.Toast.LENGTH_LONG).show()
            refreshCompanionButton()
        } else {
            log("已取消系统伴侣设备绑定")
            android.widget.Toast.makeText(this, "已取消系统蓝牙伴侣绑定", android.widget.Toast.LENGTH_SHORT).show()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        tvStatus = findViewById(R.id.tvStatus)
        tvLog = findViewById(R.id.tvLog)
        etPairJson = findViewById(R.id.etPairJson)

        requestNeededPermissions()
        migrateCompanionBindingsV2()
        refreshStatus()
        refreshCompanionButton()
        if (CryptoManager.loadPairedPc(this) != null) {
            ensureWakeListenersRunning()
        }

        findViewById<Button>(R.id.btnScanQr).setOnClickListener {
            val opts = ScanOptions().apply {
                setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                setPrompt("请扫描电脑端 HelloBridge 一次性二维码")
                setBeepEnabled(false)
                setOrientationLocked(true)
            }
            qrLauncher.launch(opts)
        }

        findViewById<Button>(R.id.btnPair).setOnClickListener {
            val raw = etPairJson.text.toString().trim()
            if (raw.isEmpty()) {
                log("请先扫码或粘贴配对 JSON")
                return@setOnClickListener
            }
            promptPcPasswordAndPair(raw)
        }

        findViewById<Button>(R.id.btnLockPc).setOnClickListener {
            CoroutineScope(Dispatchers.Main).launch {
                lockPcRemotely()
            }
        }

        val swProximity = findViewById<com.google.android.material.materialswitch.MaterialSwitch>(R.id.swProximity)
        swProximity.isChecked = CryptoManager.isProximityEnabled(this)
        swProximity.setOnCheckedChangeListener { _, isChecked ->
            CryptoManager.setProximityEnabled(this, isChecked)
            val svc = Intent(this, BridgeForegroundService::class.java)
            ContextCompat.startForegroundService(this, svc)
            log(if (isChecked) "已开启离席自动锁屏 BLE 广播（请在电脑端同步开启开关）" else "已关闭离席自动锁屏 BLE 广播")
        }

        findViewById<Button>(R.id.btnStartService).setOnClickListener {
            ensureWakeListenersRunning()
        }

        findViewById<Button>(R.id.btnTestBiometric).setOnClickListener {
            testBiometricTee()
        }

        findViewById<Button>(R.id.btnCompanionBind).setOnClickListener {
            requestCompanionAssociation()
        }

        findViewById<Button>(R.id.btnOpenAppSettings).setOnClickListener {
            val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                data = Uri.fromParts("package", packageName, null)
            }
            startActivity(intent)
        }
    }

    private fun refreshCompanionButton() {
        val btn = findViewById<Button>(R.id.btnCompanionBind) ?: return
        val cdm = getSystemService(CompanionDeviceManager::class.java)
        val count = try {
            cdm?.myAssociations?.size ?: 0
        } catch (_: Exception) {
            0
        }
        btn.text = if (count > 0) {
            "已绑定系统蓝牙伴侣（双重保活已生效）"
        } else {
            "绑定系统蓝牙伴侣（双重保活）"
        }
    }

    /** Drops every system companion binding this app holds (e.g. before binding a newly paired PC). */
    private fun clearCompanionAssociations() {
        val cdm = getSystemService(CompanionDeviceManager::class.java) ?: return
        try {
            for (a in cdm.myAssociations) {
                try { cdm.disassociate(a.id) } catch (_: Exception) {}
            }
        } catch (_: Exception) {
        }
    }

    /**
     * Up to v0.1.1 every HelloBridge PC advertised the same BLE UUID, so the companion picker could bind
     * a stranger's PC. Drop those old bindings once; the user re-binds and only sees their paired PC.
     */
    private fun migrateCompanionBindingsV2() {
        val prefs = getSharedPreferences("app_migrations", MODE_PRIVATE)
        if (prefs.getBoolean("companion_v2", false)) return
        val hadAny = try {
            (getSystemService(CompanionDeviceManager::class.java)?.myAssociations?.size ?: 0) > 0
        } catch (_: Exception) { false }
        clearCompanionAssociations()
        prefs.edit().putBoolean("companion_v2", true).apply()
        if (hadAny) log("蓝牙协议已升级：旧的系统蓝牙伴侣绑定已清除，请重新点击绑定")
    }

    private fun requestCompanionAssociation() {
        val cdm = getSystemService(CompanionDeviceManager::class.java)
        if (cdm == null) {
            log("当前系统不支持 CompanionDeviceManager")
            return
        }
        // Only the PC this phone is paired with may be bound. Its BLE service UUIDs are derived from
        // its name, so other HelloBridge PCs nearby never show up in the system picker.
        val paired = CryptoManager.loadPairedPc(this)
        if (paired == null) {
            log("请先扫码配对电脑，再绑定系统蓝牙伴侣")
            android.widget.Toast.makeText(this, "请先扫码配对电脑，再绑定系统蓝牙伴侣", android.widget.Toast.LENGTH_LONG).show()
            return
        }
        try {
            val unlockBleFilter = BluetoothLeDeviceFilter.Builder()
                .setScanFilter(
                    ScanFilter.Builder()
                        .setServiceUuid(ParcelUuid(BleGattClient.deriveServiceUuid(paired.pcName, "unlock")))
                        .build()
                )
                .build()
            val controlBleFilter = BluetoothLeDeviceFilter.Builder()
                .setScanFilter(
                    ScanFilter.Builder()
                        .setServiceUuid(ParcelUuid(BleGattClient.deriveServiceUuid(paired.pcName, "control")))
                        .build()
                )
                .build()
            val req = AssociationRequest.Builder()
                .addDeviceFilter(controlBleFilter)
                .addDeviceFilter(unlockBleFilter)
                .setSingleDevice(false)
                .build()

            log("正在搜索已配对的电脑 ${paired.pcName} ...")
            cdm.associate(
                req,
                ContextCompat.getMainExecutor(this),
                object : CompanionDeviceManager.Callback() {
                    override fun onAssociationPending(intentSender: IntentSender) {
                        companionLauncher.launch(IntentSenderRequest.Builder(intentSender).build())
                    }

                    override fun onAssociationCreated(associationInfo: AssociationInfo) {
                        val mac = associationInfo.deviceMacAddress?.toString()
                        if (mac != null) {
                            try {
                                cdm.startObservingDevicePresence(mac)
                            } catch (_: Exception) {
                            }
                        }
                        runOnUiThread {
                            log("系统蓝牙伴侣设备关联成功！($mac)")
                        }
                    }

                    override fun onFailure(error: CharSequence?) {
                        runOnUiThread {
                            log("伴侣设备绑定失败：${error ?: "未找到广播中的电脑"}")
                        }
                    }
                }
            )
        } catch (e: Exception) {
            log("发起伴侣设备绑定失败：${e.message}")
        }
    }

    private fun requestNeededPermissions() {
        val perms = mutableListOf(
            Manifest.permission.BLUETOOTH_SCAN,
            Manifest.permission.BLUETOOTH_CONNECT,
            Manifest.permission.BLUETOOTH_ADVERTISE,
            Manifest.permission.CAMERA
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            perms.add(Manifest.permission.POST_NOTIFICATIONS)
        }
        permLauncher.launch(perms.toTypedArray())
    }

    private fun refreshStatus() {
        val info = CryptoManager.loadPairedPc(this)
        tvStatus.text = if (info == null) {
            "尚未绑定电脑\n请点击下方「扫码配对电脑」完成首次连接"
        } else {
            "已绑定电脑：${info.pcName}\n电脑 IP：${info.pcIps.joinToString()}\n本机标识：${info.deviceId}\n硬件强生物识别 TEE：${if (info.usesStrongBioCrypto) "已启用" else "兼容模式（支持人脸/指纹）"}"
        }
    }

    private fun log(msg: String) {
        android.util.Log.d("HelloBridge", msg)
    }

    private fun promptPcPasswordAndPair(qrJsonStr: String) {
        val input = EditText(this).apply {
            hint = "微软账号请填微软密码，本地账号请填开机密码（非 PIN 码）"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            setPadding(48, 32, 48, 32)
        }
        AlertDialog.Builder(this)
            .setTitle("二次安全校验")
            .setMessage("为防止他人盗扫二维码，请再输入一遍电脑登录密码（微软账号填微软密码，本地账号填开机密码，不可填 PIN 码；全程零明文传输）：")
            .setView(input)
            .setCancelable(false)
            .setPositiveButton("验证并配对") { _, _ ->
                val pwd = input.text.toString()
                if (pwd.isEmpty()) {
                    tvStatus.text = "配对已取消：未输入电脑密码"
                    log("配对已取消：未输入电脑开机密码")
                    return@setPositiveButton
                }
                CoroutineScope(Dispatchers.Main).launch {
                    pairWithPc(qrJsonStr, pwd)
                }
            }
            .setNegativeButton("取消") { _, _ ->
                log("已取消配对")
            }
            .show()
    }

    private suspend fun pairWithPc(qrJsonStr: String, pcPassword: String) {
        try {
            val qr = JSONObject(qrJsonStr)
            val pcName = qr.getString("pc_name")
            val port = qr.getInt("port")
            val token = qr.getString("pairing_token")
            val pcPkB64 = qr.getString("pc_ephemeral_pk_b64")
            val ipsArr = qr.getJSONArray("host_ips")
            val ips = (0 until ipsArr.length()).map { ipsArr.getString(it) }
            val pcBleAddr = qr.optString("pc_ble_addr", "").ifBlank { null }
            tvStatus.text = "正在连接电脑 $pcName..."
            log("扫码成功，正在尝试连接电脑（局域网/纯蓝牙 BLE）...")

            val deviceId = CryptoManager.getOrCreateDeviceId(this)
            val deviceName = "${Build.BRAND} ${Build.MODEL}"
            val phKp = CryptoManager.generateX25519KeyPair()
            val phPkRaw = CryptoManager.rawPublicKeyFromX25519(phKp)
            val pcPkRaw = Base64.decode(pcPkB64, Base64.NO_WRAP)

            val shared = CryptoManager.x25519SharedSecret(phKp, pcPkRaw)
            val (pairKey, localSas) = CryptoManager.derivePairKeyAndSas(shared, token)
            val pwdProofB64 = CryptoManager.computePasswordProofB64(pairKey, pcPassword)

            val reqJson = JSONObject().apply {
                put("type", "pair_request")
                put("pairing_token", token)
                put("device_id", deviceId)
                put("device_name", deviceName)
                put("phone_ephemeral_pk_b64", Base64.encodeToString(phPkRaw, Base64.NO_WRAP))
                put("password_proof_b64", pwdProofB64)
            }.toString()

            val respLine = withContext(Dispatchers.IO) {
                var reply: String? = null
                // 1. Try LAN TCP first (fast 1.2s per IP)
                for (ip in ips) {
                    try {
                        Socket().use { sock ->
                            sock.connect(InetSocketAddress(ip, port), 1200)
                            val w = OutputStreamWriter(sock.getOutputStream(), Charsets.UTF_8)
                            w.write(reqJson)
                            w.write("\n")
                            w.flush()
                            val r = BufferedReader(InputStreamReader(sock.getInputStream(), Charsets.UTF_8))
                            reply = r.readLine()
                        }
                        if (reply != null) break
                    } catch (_: Exception) {
                    }
                }
                // 2. Fallback to Pure BLE GATT Pairing (zero Wi-Fi / zero Hotspot needed!)
                if (reply == null) {
                    withContext(Dispatchers.Main) {
                        tvStatus.text = "局域网未连通，正在通过纯蓝牙 BLE 连接电脑..."
                        log("局域网不可达，切换纯蓝牙 BLE GATT 配对 (MAC=${pcBleAddr ?: "扫描"})...")
                    }
                    reply = BleGattClient.pairOverBle(this@MainActivity, pcName, reqJson, pcBleAddr)
                }
                reply ?: throw RuntimeException("局域网与蓝牙 BLE 均未能连接到电脑")
            }

            val resp = JSONObject(respLine)
            if (!resp.optBoolean("accepted", false)) {
                val errMsg = resp.optString("error", "配对被拒绝")
                tvStatus.text = "配对失败：$errMsg"
                log("配对被电脑拒绝：$errMsg")
                return
            }
            val remoteSas = resp.getString("sas_code")
            if (remoteSas != localSas) {
                log("SAS mismatch! local=$localSas remote=$remoteSas")
                return
            }

            val wNonce = Base64.decode(resp.getString("wrapped_unlock_key_nonce_b64"), Base64.NO_WRAP)
            val wCt = Base64.decode(resp.getString("wrapped_unlock_key_ct_b64"), Base64.NO_WRAP)
            val kUnlock = CryptoManager.aesGcmDecrypt(pairKey, wNonce, wCt)

            CryptoManager.storePairedPc(this, deviceId, pcName, ips, 47832, pairKey, kUnlock)
            // A companion binding belongs to the previously paired PC: drop it so it can be re-bound.
            clearCompanionAssociations()
            refreshCompanionButton()
            kUnlock.fill(0)
            refreshStatus()
            log("配对成功！已连接 $pcName，安全校验码 SAS：$localSas")
            ensureWakeListenersRunning()
        } catch (e: Exception) {
            val detail = "${e.javaClass.simpleName}: ${e.message ?: "未知错误"}"
            tvStatus.text = "配对失败：$detail"
            log("配对失败：$detail")
        }
    }

    private fun ensureWakeListenersRunning() {
        val bleOk = WakeCoordinator.registerSystemBleWakeScan(this)
        try {
            val svc = Intent(this, BridgeForegroundService::class.java)
            ContextCompat.startForegroundService(this, svc)
        } catch (_: Exception) {
        }
        log(if (bleOk) "系统级蓝牙冷启动唤醒 + 后台监听已启动" else "后台监听已启动（请确认已开启蓝牙与扫描权限）")
    }

    private fun testBiometricTee() {
        val info = CryptoManager.loadPairedPc(this)
        if (info == null) {
            log("Pair with PC first before testing TEE unwrap.")
            return
        }
        val prompt = BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    try {
                        val k = CryptoManager.unwrapKUnlock(info, result.cryptoObject?.cipher)
                        val ok = k.size == 32
                        k.fill(0)
                        log("TEE Biometric unwrap SUCCESS (32-byte key=$ok)")
                    } catch (e: Exception) {
                        log("TEE unwrap failed: ${e.message}")
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    log("Biometric error ($errorCode): $errString")
                }
            }
        )
        val cipher = CryptoManager.getDecryptCipherForStrongBio(info)
        if (cipher != null) {
            val pi = BiometricPrompt.PromptInfo.Builder()
                .setTitle("Test HelloBridge TEE")
                .setNegativeButtonText("Cancel")
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .build()
            prompt.authenticate(pi, BiometricPrompt.CryptoObject(cipher))
        } else {
            val pi = BiometricPrompt.PromptInfo.Builder()
                .setTitle("Test HelloBridge Biometric")
                .setNegativeButtonText("Cancel")
                .setAllowedAuthenticators(
                    BiometricManager.Authenticators.BIOMETRIC_STRONG or
                        BiometricManager.Authenticators.BIOMETRIC_WEAK
                )
                .build()
            prompt.authenticate(pi)
        }
    }

    private suspend fun lockPcRemotely() {
        val info = CryptoManager.loadPairedPc(this)
        if (info == null) {
            log("尚未配对电脑，请先扫码配对后再使用远程锁屏。")
            return
        }
        log("正在发送加密锁屏指令到 ${info.pcName} ...")
        val reqJson = CryptoManager.buildLockRequestJson(info)
        try {
            val via = withContext(Dispatchers.IO) {
                // 1. Try LAN TCP first (instant)
                for (ip in info.pcIps) {
                    try {
                        Socket().use { sock ->
                            sock.connect(InetSocketAddress(ip, info.pcPort), 1200)
                            val w = OutputStreamWriter(sock.getOutputStream(), Charsets.UTF_8)
                            w.write(reqJson)
                            w.write("\n")
                            w.flush()
                            val r = BufferedReader(InputStreamReader(sock.getInputStream(), Charsets.UTF_8))
                            val respLine = r.readLine()
                            if (respLine != null) {
                                val resp = JSONObject(respLine)
                                if (resp.optBoolean("ok", false)) {
                                    return@withContext "局域网 ($ip)"
                                } else {
                                    throw RuntimeException(resp.optString("message", "PC 拒绝锁屏"))
                                }
                            }
                        }
                    } catch (_: Exception) {
                    }
                }
                // 2. Fallback to Pure BLE GATT Control Channel (offline, zero Wi-Fi)
                BleGattClient.sendControlOverBle(this@MainActivity, reqJson)
                "纯蓝牙 BLE GATT"
            }
            log("已通过 $via 成功锁定电脑 ${info.pcName}！")
        } catch (e: Exception) {
            log("远程锁屏失败：${e.message}")
        }
    }
}
