package io.github.yytw21.hellobridge

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import com.google.crypto.tink.subtle.X25519
import org.json.JSONArray
import org.json.JSONObject
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

object CryptoManager {
    private const val PREFS = "hellobridge_prefs"
    private const val KEY_ALIAS_BIO = "HelloBridgeBioKey"
    private const val KEY_ALIAS_WRAP = "HelloBridgeWrapKey"

    data class X25519Pair(val privateKey: ByteArray, val publicKey: ByteArray)

    data class PairedPcInfo(
        val deviceId: String,
        val pcName: String,
        val pcIps: List<String>,
        val pcPort: Int,
        val pairKey: ByteArray,
        val wrappedKUnlockNonce: ByteArray,
        val wrappedKUnlockCt: ByteArray,
        val usesStrongBioCrypto: Boolean
    )

    fun getOrCreateDeviceId(ctx: Context): String {
        val prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val existing = prefs.getString("device_id", null)
        if (existing != null) return existing
        val id = "${Build.MODEL.replace(" ", "_")}-${java.util.UUID.randomUUID().toString().take(8)}"
        prefs.edit().putString("device_id", id).apply()
        return id
    }

    fun generateX25519KeyPair(): X25519Pair {
        val priv = X25519.generatePrivateKey()
        val pub = X25519.publicFromPrivate(priv)
        return X25519Pair(priv, pub)
    }

    fun rawPublicKeyFromX25519(kp: X25519Pair): ByteArray = kp.publicKey

    fun x25519SharedSecret(kp: X25519Pair, peerRawPub: ByteArray): ByteArray {
        return X25519.computeSharedSecret(kp.privateKey, peerRawPub)
    }

    fun hkdfSha256(salt: ByteArray, ikm: ByteArray, info: ByteArray, len: Int): ByteArray {
        val macExtract = Mac.getInstance("HmacSHA256")
        val actualSalt = if (salt.isEmpty()) ByteArray(32) else salt
        macExtract.init(SecretKeySpec(actualSalt, "HmacSHA256"))
        val prk = macExtract.doFinal(ikm)

        val macExpand = Mac.getInstance("HmacSHA256")
        macExpand.init(SecretKeySpec(prk, "HmacSHA256"))
        val okm = ByteArray(len)
        var t = ByteArray(0)
        var offset = 0
        var counter = 1
        while (offset < len) {
            macExpand.reset()
            macExpand.update(t)
            macExpand.update(info)
            macExpand.update(counter.toByte())
            t = macExpand.doFinal()
            val toCopy = minOf(t.size, len - offset)
            System.arraycopy(t, 0, okm, offset, toCopy)
            offset += toCopy
            counter++
        }
        return okm
    }

    fun derivePairKeyAndSas(sharedSecret: ByteArray, pairingToken: String): Pair<ByteArray, String> {
        val salt = pairingToken.toByteArray(Charsets.UTF_8)
        val pairKey = hkdfSha256(salt, sharedSecret, "HelloBridge-PairKey-v1".toByteArray(), 32)
        val sasBytes = hkdfSha256(salt, sharedSecret, "HelloBridge-SAS-v1".toByteArray(), 4)
        val num = (((sasBytes[0].toInt() and 0xFF) shl 24) or
            ((sasBytes[1].toInt() and 0xFF) shl 16) or
            ((sasBytes[2].toInt() and 0xFF) shl 8) or
            (sasBytes[3].toInt() and 0xFF)).toLong() and 0xFFFFFFFFL
        val sas = String.format("%06d", num % 1_000_000L)
        return pairKey to sas
    }

    fun computePasswordProofB64(pairKey: ByteArray, password: String): String {
        val proof = hkdfSha256(
            pairKey,
            password.toByteArray(Charsets.UTF_8),
            "HelloBridge-PwdProof-v1".toByteArray(Charsets.UTF_8),
            32
        )
        return Base64.encodeToString(proof, Base64.NO_WRAP)
    }

    fun aesGcmDecrypt(key: ByteArray, nonce: ByteArray, ct: ByteArray, aad: ByteArray? = null): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        if (aad != null) cipher.updateAAD(aad)
        return cipher.doFinal(ct)
    }

    fun aesGcmEncrypt(key: ByteArray, nonce: ByteArray, pt: ByteArray, aad: ByteArray? = null): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        if (aad != null) cipher.updateAAD(aad)
        return cipher.doFinal(pt)
    }

    fun deriveUnlockSessionKey(pairKey: ByteArray, ephShared: ByteArray, challengeNonce: ByteArray): ByteArray {
        val ikm = pairKey + ephShared
        return hkdfSha256(challengeNonce, ikm, "HelloBridge-Unlock-v1".toByteArray(), 32)
    }

    fun buildUnlockAad(sessionId: String, challengeNonce: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        md.update(sessionId.toByteArray(Charsets.UTF_8))
        md.update(challengeNonce)
        return md.digest()
    }

    private fun getOrCreateKeystoreKey(alias: String, requireAuth: Boolean): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        if (ks.containsAlias(alias)) {
            return (ks.getEntry(alias, null) as KeyStore.SecretKeyEntry).secretKey
        }
        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
        if (requireAuth) {
            builder.setUserAuthenticationRequired(true)
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            builder.setInvalidatedByBiometricEnrollment(true)
        }
        kg.init(builder.build())
        return kg.generateKey()
    }

    fun storePairedPc(
        ctx: Context,
        deviceId: String,
        pcName: String,
        pcIps: List<String>,
        pcPort: Int,
        pairKey: ByteArray,
        kUnlock: ByteArray
    ) {
        // Store K_unlock wrapped by hardware-backed Android Keystore TEE AES-256-GCM key.
        // BiometricPrompt (Face / Fingerprint) gates every unlock before unwrapKUnlock() is called.
        val ksKey = getOrCreateKeystoreKey(KEY_ALIAS_WRAP, requireAuth = false)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, ksKey)
        val wrappedCt = cipher.doFinal(kUnlock)
        val wrappedNonce = cipher.iv

        val prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        prefs.edit()
            .putString("device_id", deviceId)
            .putString("pc_name", pcName)
            .putString("pc_ips", JSONArray(pcIps).toString())
            .putInt("pc_port", pcPort)
            .putString("pair_key_b64", Base64.encodeToString(pairKey, Base64.NO_WRAP))
            .putString("k_nonce_b64", Base64.encodeToString(wrappedNonce, Base64.NO_WRAP))
            .putString("k_ct_b64", Base64.encodeToString(wrappedCt, Base64.NO_WRAP))
            .putBoolean("uses_strong_bio", false)
            .apply()
    }

    fun loadPairedPc(ctx: Context): PairedPcInfo? {
        val prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val pcName = prefs.getString("pc_name", null) ?: return null
        val deviceId = prefs.getString("device_id", null) ?: return null
        val ipsJson = prefs.getString("pc_ips", "[]") ?: "[]"
        val arr = JSONArray(ipsJson)
        val ips = mutableListOf<String>()
        for (i in 0 until arr.length()) ips.add(arr.getString(i))
        val port = prefs.getInt("pc_port", 47832)
        val pairKey = Base64.decode(prefs.getString("pair_key_b64", "")!!, Base64.NO_WRAP)
        val nonce = Base64.decode(prefs.getString("k_nonce_b64", "")!!, Base64.NO_WRAP)
        val ct = Base64.decode(prefs.getString("k_ct_b64", "")!!, Base64.NO_WRAP)
        val usesStrong = prefs.getBoolean("uses_strong_bio", false)
        return PairedPcInfo(deviceId, pcName, ips, port, pairKey, nonce, ct, usesStrong)
    }

    fun getDecryptCipherForStrongBio(info: PairedPcInfo): Cipher? {
        if (!info.usesStrongBioCrypto) return null
        return try {
            val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            val key = (ks.getEntry(KEY_ALIAS_BIO, null) as KeyStore.SecretKeyEntry).secretKey
            Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, info.wrappedKUnlockNonce))
            }
        } catch (_: Exception) {
            null
        }
    }

    fun unwrapKUnlock(info: PairedPcInfo, unlockedCipher: Cipher?): ByteArray {
        if (unlockedCipher != null) {
            return unlockedCipher.doFinal(info.wrappedKUnlockCt)
        }
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val key = (ks.getEntry(KEY_ALIAS_WRAP, null) as KeyStore.SecretKeyEntry).secretKey
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, info.wrappedKUnlockNonce))
        return cipher.doFinal(info.wrappedKUnlockCt)
    }

    fun buildUnlockResponseJson(
        info: PairedPcInfo,
        sessionId: String,
        challengeNonceB64: String,
        pcEphPkB64: String,
        unlockedCipher: Cipher?
    ): String {
        val kUnlock = unwrapKUnlock(info, unlockedCipher)
        val challengeNonce = Base64.decode(challengeNonceB64, Base64.NO_WRAP)
        val pcEphPk = Base64.decode(pcEphPkB64, Base64.NO_WRAP)

        val ephKp = generateX25519KeyPair()
        val ephPubRaw = rawPublicKeyFromX25519(ephKp)
        val ephShared = x25519SharedSecret(ephKp, pcEphPk)
        val sessionKey = deriveUnlockSessionKey(info.pairKey, ephShared, challengeNonce)

        val gcmNonce = ByteArray(12).also { java.security.SecureRandom().nextBytes(it) }
        val aad = buildUnlockAad(sessionId, challengeNonce)
        val ct = aesGcmEncrypt(sessionKey, gcmNonce, kUnlock, aad)

        kUnlock.fill(0)
        sessionKey.fill(0)
        ephShared.fill(0)

        return JSONObject().apply {
            put("type", "unlock_response")
            put("session_id", sessionId)
            put("device_id", info.deviceId)
            put("phone_ephemeral_pk_b64", Base64.encodeToString(ephPubRaw, Base64.NO_WRAP))
            put("nonce_gcm_b64", Base64.encodeToString(gcmNonce, Base64.NO_WRAP))
            put("ciphertext_b64", Base64.encodeToString(ct, Base64.NO_WRAP))
            put("error", JSONObject.NULL)
        }.toString()
    }

    fun buildLockRequestJson(info: PairedPcInfo): String {
        val ts = System.currentTimeMillis()
        val nonce = ByteArray(16).also { java.security.SecureRandom().nextBytes(it) }
        val nonceB64 = Base64.encodeToString(nonce, Base64.NO_WRAP)
        val msg = "HelloBridge-Lock-v1|${info.deviceId}|$ts|$nonceB64"
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(info.pairKey, "HmacSHA256"))
        val macB64 = Base64.encodeToString(mac.doFinal(msg.toByteArray(Charsets.UTF_8)), Base64.NO_WRAP)

        return JSONObject().apply {
            put("type", "lock_request")
            put("device_id", info.deviceId)
            put("timestamp_ms", ts)
            put("nonce_b64", nonceB64)
            put("mac_b64", macB64)
        }.toString()
    }

    fun computePresenceTag(pairKey: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        md.update(pairKey)
        md.update("HelloBridge-Presence-v1".toByteArray(Charsets.UTF_8))
        return md.digest().copyOfRange(0, 8)
    }

    fun isProximityEnabled(ctx: Context): Boolean {
        return ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getBoolean("proximity_enabled", false)
    }

    fun setProximityEnabled(ctx: Context, enabled: Boolean) {
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putBoolean("proximity_enabled", enabled)
            .apply()
    }
}
