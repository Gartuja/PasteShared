package com.pasteshared.android.data

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.json.JSONArray
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class SecureVaultStorage(context: Context) {

    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun loadServers(): List<ServerProfile> {
        val encoded = prefs.getString(KEY_SERVERS_ENC, null) ?: return emptyList()
        return try {
            val jsonText = decryptString(encoded)
            val arr = JSONArray(jsonText)
            buildList {
                for (i in 0 until arr.length()) {
                    add(ServerProfile.fromJson(arr.getJSONObject(i)))
                }
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun saveServers(servers: List<ServerProfile>) {
        val arr = JSONArray()
        servers.forEach { arr.put(it.toJson()) }
        val encrypted = encryptString(arr.toString())
        prefs.edit().putString(KEY_SERVERS_ENC, encrypted).apply()
    }

    fun upsertServer(profile: ServerProfile): List<ServerProfile> {
        val current = loadServers().toMutableList()
        val idx = current.indexOfFirst { it.serverId == profile.serverId }
        if (idx >= 0) {
            current[idx] = profile
        } else {
            current.add(profile)
        }
        saveServers(current)
        return current
    }

    fun removeServer(serverId: String): List<ServerProfile> {
        val updated = loadServers().filterNot { it.serverId == serverId }
        saveServers(updated)
        return updated
    }

    fun isBiometricEnabled(): Boolean = prefs.getBoolean(KEY_BIOMETRIC_ENABLED, false)

    fun setBiometricEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_BIOMETRIC_ENABLED, enabled).apply()
    }

    fun isScreenShieldEnabled(): Boolean = prefs.getBoolean(KEY_SCREEN_SHIELD, false)

    fun setScreenShieldEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_SCREEN_SHIELD, enabled).apply()
    }

    private fun getOrCreateMasterKey(): SecretKey {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = keyStore.getKey(KEY_ALIAS, null) as? SecretKey
        if (existing != null) return existing

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .build()
        generator.init(spec)
        return generator.generateKey()
    }

    private fun encryptString(plaintext: String): String {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateMasterKey())
        val iv = cipher.iv
        val cipherBytes = cipher.doFinal(plaintext.toByteArray(StandardCharsets.UTF_8))
        val combined = ByteArray(1 + iv.size + cipherBytes.size)
        combined[0] = iv.size.toByte()
        System.arraycopy(iv, 0, combined, 1, iv.size)
        System.arraycopy(cipherBytes, 0, combined, 1 + iv.size, cipherBytes.size)
        return Base64.encodeToString(combined, Base64.NO_WRAP)
    }

    private fun decryptString(encoded: String): String {
        val combined = Base64.decode(encoded, Base64.NO_WRAP)
        val ivLen = combined[0].toInt() and 0xFF
        require(ivLen in 12..16 && combined.size > 1 + ivLen) { "Dados criptografados inválidos" }
        val iv = combined.copyOfRange(1, 1 + ivLen)
        val cipherBytes = combined.copyOfRange(1 + ivLen, combined.size)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateMasterKey(), GCMParameterSpec(128, iv))
        val plainBytes = cipher.doFinal(cipherBytes)
        return String(plainBytes, StandardCharsets.UTF_8)
    }

    companion object {
        private const val PREFS_NAME = "pasteshared_secure_prefs"
        private const val KEY_SERVERS_ENC = "servers_enc_v1"
        private const val KEY_BIOMETRIC_ENABLED = "biometric_lock"
        private const val KEY_SCREEN_SHIELD = "screen_shield"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "pasteshared_master_aes256"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
    }
}
