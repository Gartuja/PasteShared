package com.pasteshared.android.data

import okhttp3.ConnectionSpec
import okhttp3.OkHttpClient
import okhttp3.Request
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.concurrent.TimeUnit
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.SSLContext
import javax.net.ssl.X509TrustManager

object PinnedTlsClient {

    fun normalizeHex(fingerprint: String): String =
        fingerprint.filter { it.isLetterOrDigit() }.uppercase()

    fun hexToBytes(hex: String): ByteArray {
        val clean = normalizeHex(hex)
        require(clean.length == 64 && clean.all { it in '0'..'9' || it in 'A'..'F' }) {
            "Fingerprint SHA-256 inválido"
        }
        return ByteArray(32) { i ->
            clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    fun formatColonSha256(bytes: ByteArray): String =
        bytes.joinToString(":") { "%02X".format(it) }

    fun certSha256Bytes(cert: X509Certificate): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(cert.encoded)

    fun isIpLiteralHost(host: String): Boolean {
        val clean = host.trim().trim('[', ']')
        if (clean.matches(Regex("^\\d+\\.\\d+\\.\\d+\\.\\d+$"))) return true
        return clean.contains(':')
    }

    fun shouldUseSystemCa(url: String, trustSystemCa: Boolean): Boolean {
        val host = url.trim().removePrefix("https://").substringBefore(':').substringBefore('/')
        if (host.endsWith(".trycloudflare.com", ignoreCase = true)) return true
        return trustSystemCa && !isIpLiteralHost(host)
    }

    fun buildSystemCaClient(
        connectTimeoutSec: Long = 8,
        readTimeoutSec: Long = 60,
        writeTimeoutSec: Long = 60
    ): OkHttpClient {
        return OkHttpClient.Builder()
            .connectionSpecs(listOf(ConnectionSpec.MODERN_TLS))
            .connectTimeout(connectTimeoutSec, TimeUnit.SECONDS)
            .readTimeout(readTimeoutSec, TimeUnit.SECONDS)
            .writeTimeout(writeTimeoutSec, TimeUnit.SECONDS)
            .build()
    }

    fun clientForEndpoint(
        url: String,
        pinnedSha256: String,
        trustSystemCa: Boolean,
        connectTimeoutSec: Long = 5,
        readTimeoutSec: Long = 60,
        writeTimeoutSec: Long = 60
    ): OkHttpClient {
        return if (shouldUseSystemCa(url, trustSystemCa) || pinnedSha256.isBlank()) {
            buildSystemCaClient(connectTimeoutSec, readTimeoutSec, writeTimeoutSec)
        } else {
            buildPinnedClient(pinnedSha256, connectTimeoutSec, readTimeoutSec, writeTimeoutSec)
        }
    }

    fun buildPinnedClient(
        pinnedSha256: String,
        connectTimeoutSec: Long = 5,
        readTimeoutSec: Long = 60,
        writeTimeoutSec: Long = 60
    ): OkHttpClient {
        val expectedBytes = hexToBytes(pinnedSha256)

        val trustManager = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                throw CertificateException("Autenticação mútua de cliente não utilizada")
            }

            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                if (chain.isNullOrEmpty()) {
                    throw CertificateException("Servidor não enviou certificado TLS")
                }
                val actual = certSha256Bytes(chain[0])
                if (!MessageDigest.isEqual(actual, expectedBytes)) {
                    throw CertificateException(
                        "Certificado TLS não corresponde ao fingerprint fixado!"
                    )
                }
            }

            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }

        val hostnameVerifier = HostnameVerifier { _, session ->
            val certs = runCatching { session.peerCertificates }.getOrNull() ?: return@HostnameVerifier false
            val leaf = certs.firstOrNull() as? X509Certificate ?: return@HostnameVerifier false
            MessageDigest.isEqual(certSha256Bytes(leaf), expectedBytes)
        }

        val sslContext = SSLContext.getInstance("TLS").apply {
            init(null, arrayOf(trustManager), SecureRandom())
        }

        return OkHttpClient.Builder()
            .sslSocketFactory(sslContext.socketFactory, trustManager)
            .hostnameVerifier(hostnameVerifier)
            .connectionSpecs(listOf(ConnectionSpec.MODERN_TLS))
            .connectTimeout(connectTimeoutSec, TimeUnit.SECONDS)
            .readTimeout(readTimeoutSec, TimeUnit.SECONDS)
            .writeTimeout(writeTimeoutSec, TimeUnit.SECONDS)
            .build()
    }

    fun probeServerFingerprint(baseUrl: String): String =
        formatColonSha256(captureServerCertificateBytes(baseUrl))

    fun captureServerCertificateBytes(baseUrl: String): ByteArray {
        var captured: ByteArray? = null
        val probeTm = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                val leaf = chain?.firstOrNull() ?: throw CertificateException("Sem certificado")
                captured = certSha256Bytes(leaf)
            }
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }

        val sslContext = SSLContext.getInstance("TLS").apply {
            init(null, arrayOf(probeTm), SecureRandom())
        }

        val client = OkHttpClient.Builder()
            .sslSocketFactory(sslContext.socketFactory, probeTm)
            .hostnameVerifier { _, _ -> true }
            .connectionSpecs(listOf(ConnectionSpec.MODERN_TLS))
            .connectTimeout(5, TimeUnit.SECONDS)
            .readTimeout(5, TimeUnit.SECONDS)
            .build()

        val req = Request.Builder()
            .url("${baseUrl.trimEnd('/')}/api/v1/health")
            .get()
            .build()

        client.newCall(req).execute().use { resp ->
            if (!resp.isSuccessful) {
                throw IllegalStateException("Servidor respondeu HTTP ${resp.code}")
            }
        }

        return captured ?: throw IllegalStateException("Não foi possível ler o certificado TLS")
    }
}
