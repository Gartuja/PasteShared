package com.pasteshared.android.data

import org.json.JSONArray
import org.json.JSONObject
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.text.DecimalFormat
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

data class ServerProfile(
    val serverId: String,
    val serverName: String,
    val deviceId: String,
    val token: String,
    val certSha256: String,
    val endpoints: List<String>,
    val activeEndpoint: String,
    val trustSystemCa: Boolean = false
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("serverId", serverId)
        put("serverName", serverName)
        put("deviceId", deviceId)
        put("token", token)
        put("certSha256", certSha256)
        put("endpoints", JSONArray(endpoints))
        put("activeEndpoint", activeEndpoint)
        put("trustSystemCa", trustSystemCa)
    }

    companion object {
        fun fromJson(obj: JSONObject): ServerProfile {
            val epsJson = obj.optJSONArray("endpoints") ?: JSONArray()
            val eps = buildList {
                for (i in 0 until epsJson.length()) {
                    val v = epsJson.optString(i).trim()
                    if (v.isNotEmpty()) add(v)
                }
            }
            val active = obj.optString("activeEndpoint").ifBlank { eps.firstOrNull().orEmpty() }
            return ServerProfile(
                serverId = obj.getString("serverId"),
                serverName = obj.getString("serverName"),
                deviceId = obj.getString("deviceId"),
                token = obj.getString("token"),
                certSha256 = obj.getString("certSha256"),
                endpoints = eps,
                activeEndpoint = active,
                trustSystemCa = obj.optBoolean("trustSystemCa", false)
            )
        }
    }
}

data class PairingPayload(
    val version: Int,
    val serverId: String,
    val serverName: String,
    val certSha256: String,
    val pairingCode: String,
    val endpoints: List<String>
)

object PairingParser {
    fun parse(rawInput: String): PairingPayload? {
        val trimmed = rawInput.trim()
        if (trimmed.isEmpty()) return null

        val jsonText = if (
            trimmed.startsWith("pasteshared://", ignoreCase = true) ||
            trimmed.startsWith("vaultlink://", ignoreCase = true)
        ) {
            val queryPart = trimmed.substringAfter("?", "")
            val dParam = queryPart
                .split("&")
                .firstOrNull { it.startsWith("d=") }
                ?.substringAfter("d=")
                ?.trim()
                ?: return null
            decodeBase64Url(dParam) ?: return null
        } else {
            trimmed
        }

        return try {
            val obj = JSONObject(jsonText)
            val epsArr = obj.optJSONArray("ep") ?: JSONArray()
            val eps = buildList {
                for (i in 0 until epsArr.length()) {
                    val url = epsArr.optString(i).trim().trimEnd('/')
                    if (url.startsWith("https://")) add(url)
                }
            }
            val fp = obj.optString("fp").trim()
            val code = obj.optString("code").trim()
            if (fp.isEmpty() || code.isEmpty()) return null

            PairingPayload(
                version = obj.optInt("v", 1),
                serverId = obj.optString("id", ""),
                serverName = obj.optString("name", "Computador"),
                certSha256 = fp,
                pairingCode = code,
                endpoints = eps
            )
        } catch (_: Exception) {
            null
        }
    }

    private fun decodeBase64Url(input: String): String? {
        return try {
            val bytes = Base64.getUrlDecoder().decode(input)
            String(bytes, StandardCharsets.UTF_8)
        } catch (_: Exception) {
            try {
                val padded = input + "=".repeat((4 - input.length % 4) % 4)
                val bytes = Base64.getUrlDecoder().decode(padded)
                String(bytes, StandardCharsets.UTF_8)
            } catch (_: Exception) {
                null
            }
        }
    }
}

data class DecodedShortCode(
    val ip: String,
    val port: Int,
    val url: String,
    val isTailscale: Boolean,
    val secretBytes: ByteArray
)

object ShortCodeCodec {
    private const val ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
    private const val DEFAULT_PORT = 8443

    fun decode(raw: String): DecodedShortCode? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return null

        val lastColon = trimmed.lastIndexOf(':')
        val (codePart, port) = if (lastColon > 0) {
            val p = trimmed.substring(lastColon + 1).trim().toIntOrNull() ?: return null
            if (p !in 1..65535) return null
            trimmed.substring(0, lastColon).trim() to p
        } else {
            trimmed to DEFAULT_PORT
        }

        val cleaned = codePart.filter { it != '-' && !it.isWhitespace() }.uppercase()
        if (cleaned.length != 13) return null
        val prefix = cleaned[0]
        if (prefix !in setOf('T', 'W', 'X')) return null

        var val60 = 0L
        for (i in 1 until cleaned.length) {
            val idx = ALPHABET.indexOf(cleaned[i])
            if (idx < 0) return null
            val60 = (val60 shl 5) or idx.toLong()
        }

        val top56 = val60 ushr 4
        val gotCsum = val60 and 0x0FL
        if (checksum4(prefix, top56) != gotCsum) return null

        val (ip, secretVal) = when (prefix) {
            'T' -> {
                val ip22 = top56 ushr 34
                val secret34 = top56 and ((1L shl 34) - 1L)
                val o1 = ((ip22 ushr 16) and 0xFFL).toInt() + 64
                val o2 = ((ip22 ushr 8) and 0xFFL).toInt()
                val o3 = (ip22 and 0xFFL).toInt()
                "100.$o1.$o2.$o3" to secret34
            }
            'W' -> {
                val is172 = ((top56 ushr 55) and 1L) == 1L
                val ip20 = (top56 ushr 35) and ((1L shl 20) - 1L)
                val secret35 = top56 and ((1L shl 35) - 1L)
                val ipStr = if (is172) {
                    val o1 = ((ip20 ushr 16) and 0xFFL).toInt() + 16
                    val o2 = ((ip20 ushr 8) and 0xFFL).toInt()
                    val o3 = (ip20 and 0xFFL).toInt()
                    "172.$o1.$o2.$o3"
                } else {
                    val o2 = ((ip20 ushr 8) and 0xFFL).toInt()
                    val o3 = (ip20 and 0xFFL).toInt()
                    "192.168.$o2.$o3"
                }
                ipStr to secret35
            }
            'X' -> {
                val ip24 = top56 ushr 32
                val secret32 = top56 and ((1L shl 32) - 1L)
                val o1 = ((ip24 ushr 16) and 0xFFL).toInt()
                val o2 = ((ip24 ushr 8) and 0xFFL).toInt()
                val o3 = (ip24 and 0xFFL).toInt()
                "10.$o1.$o2.$o3" to secret32
            }
            else -> return null
        }

        val secretBytes = ByteBuffer.allocate(8).putLong(secretVal).array()
        return DecodedShortCode(
            ip = ip,
            port = port,
            url = "https://$ip:$port",
            isTailscale = (prefix == 'T'),
            secretBytes = secretBytes
        )
    }

    private fun checksum4(prefix: Char, top56: Long): Long {
        val buf = ByteBuffer.allocate(9)
            .put(prefix.code.toByte())
            .putLong(top56)
            .array()
        val digest = MessageDigest.getInstance("SHA-256").digest(buf)
        return (digest[0].toInt() and 0x0F).toLong()
    }

    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }
}

data class ServerCapabilities(
    val allowUpload: Boolean,
    val allowMkdir: Boolean,
    val allowRename: Boolean,
    val allowDelete: Boolean,
    val allowPowerCommands: Boolean,
    val maxUploadBytes: Long,
    val maxZipBytes: Long
)

data class SharedRoot(
    val id: String,
    val name: String,
    val readOnly: Boolean
)

data class ServerInfo(
    val serverId: String,
    val serverName: String,
    val os: String,
    val capabilities: ServerCapabilities,
    val roots: List<SharedRoot>
)

data class FileEntry(
    val name: String,
    val relPath: String,
    val isDir: Boolean,
    val size: Long,
    val modifiedAt: String?,
    val mimeType: String?
)

enum class FileCategory {
    FOLDER,
    IMAGE,
    VIDEO,
    AUDIO,
    PDF,
    ARCHIVE,
    CODE_OR_TEXT,
    OTHER
}

object Formatters {
    private val dec = DecimalFormat("#,##0.#")

    fun formatBytes(bytes: Long): String {
        if (bytes < 1024L) return "$bytes B"
        val kb = bytes / 1024.0
        if (kb < 1024.0) return "${dec.format(kb)} KB"
        val mb = kb / 1024.0
        if (mb < 1024.0) return "${dec.format(mb)} MB"
        val gb = mb / 1024.0
        return "${dec.format(gb)} GB"
    }

    fun formatDateShort(iso: String?): String {
        if (iso.isNullOrBlank()) return ""
        return iso.take(16).replace('T', ' ')
    }

    fun formatDurationMs(ms: Long): String {
        if (ms <= 0L) return "00:00"
        val totalSec = ms / 1000L
        val mins = totalSec / 60L
        val secs = totalSec % 60L
        val hrs = mins / 60L
        return if (hrs > 0) {
            "%d:%02d:%02d".format(hrs, mins % 60, secs)
        } else {
            "%02d:%02d".format(mins, secs)
        }
    }

    fun categorize(entry: FileEntry): FileCategory {
        if (entry.isDir) return FileCategory.FOLDER
        val ext = entry.name.substringAfterLast('.', "").lowercase()
        val mime = entry.mimeType.orEmpty().lowercase()
        return when {
            mime.startsWith("image/") || ext in setOf("jpg", "jpeg", "png", "webp", "gif", "bmp") -> FileCategory.IMAGE
            mime.startsWith("video/") || ext in setOf("mp4", "mkv", "mov", "webm", "avi", "m4v", "3gp") -> FileCategory.VIDEO
            mime.startsWith("audio/") || ext in setOf("mp3", "wav", "ogg", "flac", "m4a", "aac", "opus") -> FileCategory.AUDIO
            mime == "application/pdf" || ext == "pdf" -> FileCategory.PDF
            ext in setOf("zip", "rar", "7z", "tar", "gz", "xz") -> FileCategory.ARCHIVE
            mime.startsWith("text/") || ext in setOf(
                "txt", "md", "json", "xml", "yaml", "yml", "toml", "ini", "cfg",
                "log", "csv", "kt", "java", "rs", "py", "js", "ts", "html", "css", "sh", "ps1"
            ) -> FileCategory.CODE_OR_TEXT
            else -> FileCategory.OTHER
        }
    }

    fun normalizeHttpsUrl(raw: String, defaultPort: Int = 8443): String? {
        val trimmed = raw.trim().trimEnd('/')
        if (trimmed.isEmpty()) return null
        val withScheme = when {
            trimmed.startsWith("https://", ignoreCase = true) -> trimmed
            trimmed.startsWith("http://", ignoreCase = true) -> return null
            else -> "https://$trimmed"
        }
        val hostPart = withScheme.removePrefix("https://")
        if (hostPart.isBlank()) return null
        return if (!hostPart.contains(':') && !hostPart.contains('/')) {
            "$withScheme:$defaultPort"
        } else {
            withScheme
        }
    }

    fun normalizeCloudflareUrl(slugOrUrl: String): String? {
        val trimmed = slugOrUrl.trim().trimEnd('/')
        if (trimmed.isEmpty() || trimmed.startsWith("http://", ignoreCase = true)) return null
        if (trimmed.startsWith("https://", ignoreCase = true)) {
            val host = trimmed.removePrefix("https://")
            return if (host.endsWith(".trycloudflare.com", ignoreCase = true) && !host.contains('/')) {
                "https://${host.lowercase()}"
            } else {
                null
            }
        }
        if (trimmed.endsWith(".trycloudflare.com", ignoreCase = true)) {
            return "https://${trimmed.lowercase()}"
        }
        val cleanSlug = trimmed.lowercase()
        if (!cleanSlug.matches(Regex("^[a-z0-9-]+$"))) return null
        return "https://$cleanSlug.trycloudflare.com"
    }

    fun classifyEndpointLabel(url: String): String {
        val host = url.removePrefix("https://").substringBefore(':').substringBefore('/')
        return when {
            host.endsWith(".trycloudflare.com", ignoreCase = true) -> "Túnel Cloudflare"
            isTailscaleIp(host) -> "Tailscale VPN"
            host.startsWith("192.168.") || host.startsWith("10.") || is172Private(host) -> "Wi-Fi Local"
            else -> "DDNS / Direto"
        }
    }

    private fun isTailscaleIp(host: String): Boolean {
        val parts = host.split('.')
        if (parts.size != 4) return false
        val o0 = parts[0].toIntOrNull() ?: return false
        val o1 = parts[1].toIntOrNull() ?: return false
        return o0 == 100 && (o1 in 64..127)
    }

    private fun is172Private(host: String): Boolean {
        val parts = host.split('.')
        if (parts.size != 4) return false
        val o0 = parts[0].toIntOrNull() ?: return false
        val o1 = parts[1].toIntOrNull() ?: return false
        return o0 == 172 && (o1 in 16..31)
    }
}
