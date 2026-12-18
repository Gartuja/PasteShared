package com.pasteshared.android.data

import android.content.ContentValues
import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.MultipartBody
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import okio.BufferedSink
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.OutputStream
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64

class VaultRepository(private val context: Context) {

    suspend fun probeFingerprint(baseUrl: String): String = withContext(Dispatchers.IO) {
        PinnedTlsClient.probeServerFingerprint(baseUrl)
    }

    fun buildDownloadUrl(profile: ServerProfile, rootId: String, relPath: String): String {
        return "${profile.activeEndpoint.trimEnd('/')}/api/v1/download"
            .toHttpUrl()
            .newBuilder()
            .addQueryParameter("root", rootId)
            .addQueryParameter("path", relPath)
            .build()
            .toString()
    }

    fun buildStreamClient(profile: ServerProfile): OkHttpClient {
        return PinnedTlsClient.clientForEndpoint(
            url = profile.activeEndpoint,
            pinnedSha256 = profile.certSha256,
            trustSystemCa = profile.trustSystemCa,
            connectTimeoutSec = 8,
            readTimeoutSec = 120
        )
    }

    suspend fun pairWithShortCode(
        rawCode: String,
        pin: String?,
        deviceName: String
    ): ServerProfile = withContext(Dispatchers.IO) {
        val decoded = ShortCodeCodec.decode(rawCode)
            ?: throw IllegalArgumentException("Código inválido. Confira os caracteres (ex: T-XXXX-XXXX-XXXX).")

        val certBytes = PinnedTlsClient.captureServerCertificateBytes(decoded.url)
        val certSha256Colon = PinnedTlsClient.formatColonSha256(certBytes)
        val pinnedClient = PinnedTlsClient.buildPinnedClient(certSha256Colon, connectTimeoutSec = 5, readTimeoutSec = 15)

        val chReq = Request.Builder()
            .url("${decoded.url}/api/v1/pair-challenge")
            .get()
            .build()

        val (serverNonceB64, requiresPin, serverName) = pinnedClient.newCall(chReq).execute().use { resp ->
            val text = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) {
                throw ApiException(resp.code, parseApiError(text) ?: "Erro HTTP ${resp.code}")
            }
            val obj = JSONObject(text)
            Triple(
                obj.getString("server_nonce"),
                obj.optBoolean("requires_pin", false),
                obj.optString("server_name", "Computador")
            )
        }

        if (requiresPin && pin.isNullOrEmpty()) {
            throw PinRequiredException(serverName)
        }

        val nonceBytes = Base64.getUrlDecoder().decode(serverNonceB64)
        val clientMsg = "pasteshared-client-pair:".toByteArray(StandardCharsets.UTF_8) + certBytes + nonceBytes
        val clientProofB64 = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(ShortCodeCodec.hmacSha256(decoded.secretBytes, clientMsg))

        val bodyJson = JSONObject().apply {
            put("server_nonce", serverNonceB64)
            put("client_proof", clientProofB64)
            put("pin", pin.orEmpty())
            put("device_name", deviceName.trim().ifEmpty { Build.MODEL ?: "Android" })
        }

        val pairReq = Request.Builder()
            .url("${decoded.url}/api/v1/pair-code")
            .post(bodyJson.toString().toRequestBody(JSON_MEDIA))
            .build()

        pinnedClient.newCall(pairReq).execute().use { resp ->
            val text = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) {
                throw ApiException(resp.code, parseApiError(text) ?: "Erro HTTP ${resp.code}")
            }
            val obj = JSONObject(text)
            val token = obj.getString("token")
            val serverProofB64 = obj.getString("server_proof")

            val ackMsg = "pasteshared-server-ack:".toByteArray(StandardCharsets.UTF_8) +
                certBytes + nonceBytes + token.toByteArray(StandardCharsets.UTF_8)
            val expectedProof = ShortCodeCodec.hmacSha256(decoded.secretBytes, ackMsg)
            val receivedProof = runCatching { Base64.getUrlDecoder().decode(serverProofB64) }.getOrNull()
                ?: throw SecurityException("Prova criptográfica do servidor inválida.")

            if (!MessageDigest.isEqual(expectedProof, receivedProof)) {
                throw SecurityException("Falha na autenticação criptográfica do servidor (possível interceptação).")
            }

            val epsJson = obj.optJSONArray("endpoints")
            val serverEndpoints = buildList {
                add(decoded.url)
                if (epsJson != null) {
                    for (i in 0 until epsJson.length()) {
                        val u = epsJson.optString(i).trim().trimEnd('/')
                        if (u.startsWith("https://")) add(u)
                    }
                }
            }.distinct()

            ServerProfile(
                serverId = obj.getString("server_id"),
                serverName = obj.getString("server_name"),
                deviceId = obj.getString("device_id"),
                token = token,
                certSha256 = certSha256Colon,
                endpoints = serverEndpoints,
                activeEndpoint = decoded.url
            )
        }
    }

    suspend fun pairServer(
        endpoints: List<String>,
        pairingCode: String,
        pin: String,
        certSha256: String,
        deviceName: String,
        trustSystemCa: Boolean = false
    ): ServerProfile = withContext(Dispatchers.IO) {
        val cleanEndpoints = endpoints.mapNotNull { Formatters.normalizeHttpsUrl(it) }.distinct()
        require(cleanEndpoints.isNotEmpty()) { "Informe pelo menos um endereço HTTPS válido do PC." }

        val normalizedPin = if (certSha256.isNotBlank()) {
            PinnedTlsClient.formatColonSha256(PinnedTlsClient.hexToBytes(certSha256))
        } else {
            ""
        }

        val bodyJson = JSONObject().apply {
            put("pairing_code", pairingCode.trim())
            put("pin", pin)
            put("device_name", deviceName.trim().ifEmpty { Build.MODEL ?: "Android" })
        }

        var lastError: Exception? = null
        for (ep in cleanEndpoints) {
            try {
                val client = PinnedTlsClient.clientForEndpoint(
                    url = ep,
                    pinnedSha256 = normalizedPin,
                    trustSystemCa = trustSystemCa,
                    connectTimeoutSec = 6,
                    readTimeoutSec = 15
                )
                val req = Request.Builder()
                    .url("$ep/api/v1/pair")
                    .post(bodyJson.toString().toRequestBody(JSON_MEDIA))
                    .build()

                client.newCall(req).execute().use { resp ->
                    val respText = resp.body?.string().orEmpty()
                    if (!resp.isSuccessful) {
                        val msg = parseApiError(respText) ?: "Erro HTTP ${resp.code}"
                        if (resp.code == 401 || resp.code == 429 || resp.code == 400) {
                            throw ApiException(resp.code, msg)
                        }
                        throw IOException(msg)
                    }
                    val obj = JSONObject(respText)
                    val epsJson = obj.optJSONArray("endpoints")
                    val mergedEndpoints = buildList {
                        addAll(cleanEndpoints)
                        if (epsJson != null) {
                            for (i in 0 until epsJson.length()) {
                                val u = epsJson.optString(i).trim().trimEnd('/')
                                if (u.startsWith("https://")) add(u)
                            }
                        }
                    }.distinct()
                    return@withContext ServerProfile(
                        serverId = obj.getString("server_id"),
                        serverName = obj.getString("server_name"),
                        deviceId = obj.getString("device_id"),
                        token = obj.getString("token"),
                        certSha256 = normalizedPin,
                        endpoints = mergedEndpoints,
                        activeEndpoint = ep,
                        trustSystemCa = trustSystemCa
                    )
                }
            } catch (e: ApiException) {
                throw e
            } catch (e: Exception) {
                lastError = e
            }
        }
        throw lastError ?: IOException("Não foi possível alcançar o computador em nenhum endereço.")
    }

    suspend fun connectAndFetchInfo(profile: ServerProfile): Pair<String, ServerInfo> =
        withContext(Dispatchers.IO) {
            val candidates = (listOf(profile.activeEndpoint) + profile.endpoints)
                .map { it.trimEnd('/') }
                .filter { it.isNotEmpty() }
                .distinct()

            var lastError: Exception? = null

            for (ep in candidates) {
                try {
                    val client = PinnedTlsClient.clientForEndpoint(
                        url = ep,
                        pinnedSha256 = profile.certSha256,
                        trustSystemCa = profile.trustSystemCa,
                        connectTimeoutSec = 5,
                        readTimeoutSec = 10
                    )
                    val req = Request.Builder()
                        .url("$ep/api/v1/info")
                        .header("Authorization", "Bearer ${profile.token}")
                        .get()
                        .build()

                    client.newCall(req).execute().use { resp ->
                        val text = resp.body?.string().orEmpty()
                        if (!resp.isSuccessful) {
                            val msg = parseApiError(text) ?: "Erro HTTP ${resp.code}"
                            if (resp.code == 401 || resp.code == 429) throw ApiException(resp.code, msg)
                            throw IOException(msg)
                        }
                        return@withContext ep to parseServerInfo(JSONObject(text))
                    }
                } catch (e: ApiException) {
                    throw e
                } catch (e: Exception) {
                    lastError = e
                }
            }
            throw lastError ?: IOException("Computador inacessível no momento.")
        }

    suspend fun listDirectory(
        profile: ServerProfile,
        rootId: String,
        relPath: String
    ): List<FileEntry> = withContext(Dispatchers.IO) {
        val client = PinnedTlsClient.clientForEndpoint(profile.activeEndpoint, profile.certSha256, profile.trustSystemCa)
        val url = "${profile.activeEndpoint.trimEnd('/')}/api/v1/list"
            .toHttpUrl()
            .newBuilder()
            .addQueryParameter("root", rootId)
            .addQueryParameter("path", relPath)
            .build()

        val req = Request.Builder()
            .url(url)
            .header("Authorization", "Bearer ${profile.token}")
            .get()
            .build()

        client.newCall(req).execute().use { resp ->
            val text = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) {
                throw ApiException(resp.code, parseApiError(text) ?: "Erro HTTP ${resp.code}")
            }
            parseEntries(JSONObject(text))
        }
    }

    suspend fun searchFiles(
        profile: ServerProfile,
        rootId: String,
        relPath: String,
        query: String
    ): List<FileEntry> = withContext(Dispatchers.IO) {
        val client = PinnedTlsClient.clientForEndpoint(profile.activeEndpoint, profile.certSha256, profile.trustSystemCa)
        val url = "${profile.activeEndpoint.trimEnd('/')}/api/v1/search"
            .toHttpUrl()
            .newBuilder()
            .addQueryParameter("root", rootId)
            .addQueryParameter("path", relPath)
            .addQueryParameter("q", query)
            .build()

        val req = Request.Builder()
            .url(url)
            .header("Authorization", "Bearer ${profile.token}")
            .get()
            .build()

        client.newCall(req).execute().use { resp ->
            val text = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) {
                throw ApiException(resp.code, parseApiError(text) ?: "Erro HTTP ${resp.code}")
            }
            parseEntries(JSONObject(text))
        }
    }

    suspend fun sendPowerCommand(profile: ServerProfile, action: String) = withContext(Dispatchers.IO) {
        val client = PinnedTlsClient.clientForEndpoint(profile.activeEndpoint, profile.certSha256, profile.trustSystemCa)
        val body = JSONObject().put("action", action).toString().toRequestBody(JSON_MEDIA)
        val req = Request.Builder()
            .url("${profile.activeEndpoint.trimEnd('/')}/api/v1/power")
            .header("Authorization", "Bearer ${profile.token}")
            .post(body)
            .build()
        client.newCall(req).execute().use { resp ->
            val text = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) {
                throw ApiException(resp.code, parseApiError(text) ?: "Erro HTTP ${resp.code}")
            }
        }
    }

    suspend fun downloadToDownloads(
        profile: ServerProfile,
        rootId: String,
        entry: FileEntry,
        asZip: Boolean,
        onProgress: (Long, Long) -> Unit
    ): String = withContext(Dispatchers.IO) {
        val endpoint = if (asZip) "archive" else "download"
        val outName = if (asZip) "${entry.name}.zip" else entry.name
        val outMime = if (asZip) "application/zip" else (entry.mimeType ?: "application/octet-stream")

        val client = PinnedTlsClient.clientForEndpoint(
            profile.activeEndpoint,
            profile.certSha256,
            profile.trustSystemCa,
            connectTimeoutSec = 5,
            readTimeoutSec = 120
        )
        val url = "${profile.activeEndpoint.trimEnd('/')}/api/v1/$endpoint"
            .toHttpUrl()
            .newBuilder()
            .addQueryParameter("root", rootId)
            .addQueryParameter("path", entry.relPath)
            .build()

        val req = Request.Builder()
            .url(url)
            .header("Authorization", "Bearer ${profile.token}")
            .get()
            .build()

        client.newCall(req).execute().use { resp ->
            if (!resp.isSuccessful) {
                val errText = resp.body?.string().orEmpty()
                throw ApiException(resp.code, parseApiError(errText) ?: "Erro HTTP ${resp.code}")
            }
            val body = resp.body ?: throw IOException("Resposta vazia do servidor.")
            val total = body.contentLength()

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                val resolver = context.contentResolver
                val values = ContentValues().apply {
                    put(MediaStore.Downloads.DISPLAY_NAME, outName)
                    put(MediaStore.Downloads.MIME_TYPE, outMime)
                    put(MediaStore.Downloads.RELATIVE_PATH, "${Environment.DIRECTORY_DOWNLOADS}/PasteShared")
                    put(MediaStore.Downloads.IS_PENDING, 1)
                }
                val itemUri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                    ?: throw IOException("Não foi possível criar arquivo em Downloads.")
                try {
                    resolver.openOutputStream(itemUri)?.use { out ->
                        streamCopy(body.byteStream(), out, total, onProgress)
                    } ?: throw IOException("Falha ao abrir fluxo de saída.")
                    values.clear()
                    values.put(MediaStore.Downloads.IS_PENDING, 0)
                    resolver.update(itemUri, values, null, null)
                    "Downloads/PasteShared/$outName"
                } catch (e: Exception) {
                    resolver.delete(itemUri, null, null)
                    throw e
                }
            } else {
                val dir = File(context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS), "PasteShared")
                if (!dir.exists()) dir.mkdirs()
                val destFile = uniqueLocalFile(dir, outName)
                try {
                    FileOutputStream(destFile).use { out ->
                        streamCopy(body.byteStream(), out, total, onProgress)
                    }
                    destFile.absolutePath
                } catch (e: Exception) {
                    destFile.delete()
                    throw e
                }
            }
        }
    }

    suspend fun downloadToCacheFile(
        profile: ServerProfile,
        rootId: String,
        entry: FileEntry,
        maxBytesLimit: Long = 0L,
        onProgress: (Long, Long) -> Unit = { _, _ -> }
    ): File = withContext(Dispatchers.IO) {
        val cacheDir = File(context.cacheDir, "pasteshared_open").apply { mkdirs() }
        val cutoff = System.currentTimeMillis() - 30 * 60 * 1000L
        cacheDir.listFiles()?.filter { it.lastModified() < cutoff }?.forEach { it.delete() }

        val client = PinnedTlsClient.clientForEndpoint(
            profile.activeEndpoint,
            profile.certSha256,
            profile.trustSystemCa,
            connectTimeoutSec = 5,
            readTimeoutSec = 120
        )
        val url = "${profile.activeEndpoint.trimEnd('/')}/api/v1/download"
            .toHttpUrl()
            .newBuilder()
            .addQueryParameter("root", rootId)
            .addQueryParameter("path", entry.relPath)
            .build()

        val req = Request.Builder()
            .url(url)
            .header("Authorization", "Bearer ${profile.token}")
            .get()
            .build()

        client.newCall(req).execute().use { resp ->
            if (!resp.isSuccessful) {
                val errText = resp.body?.string().orEmpty()
                throw ApiException(resp.code, parseApiError(errText) ?: "Erro HTTP ${resp.code}")
            }
            val body = resp.body ?: throw IOException("Resposta vazia do servidor.")
            val total = body.contentLength()
            if (maxBytesLimit > 0 && total > maxBytesLimit) {
                throw IOException("Arquivo muito grande para pré-visualização rápida (${Formatters.formatBytes(total)}). Use Baixar.")
            }

            val safeName = entry.name.replace(Regex("[^a-zA-Z0-9._-]"), "_")
            val target = File(cacheDir, "${System.currentTimeMillis()}_$safeName")
            try {
                FileOutputStream(target).use { out ->
                    streamCopy(body.byteStream(), out, total, onProgress, maxBytesLimit)
                }
                target
            } catch (e: Exception) {
                target.delete()
                throw e
            }
        }
    }

    suspend fun uploadFromUri(
        profile: ServerProfile,
        rootId: String,
        parentRelPath: String,
        uri: Uri,
        fileName: String,
        fileSize: Long,
        onProgress: (Long, Long) -> Unit
    ) = withContext(Dispatchers.IO) {
        val resolver = context.contentResolver
        val mime = resolver.getType(uri) ?: "application/octet-stream"
        val client = PinnedTlsClient.clientForEndpoint(
            profile.activeEndpoint,
            profile.certSha256,
            profile.trustSystemCa,
            connectTimeoutSec = 5,
            readTimeoutSec = 120,
            writeTimeoutSec = 120
        )

        val streamingBody = object : RequestBody() {
            override fun contentType() = mime.toMediaType()
            override fun contentLength(): Long = if (fileSize > 0) fileSize else -1L
            override fun writeTo(sink: BufferedSink) {
                val input = resolver.openInputStream(uri)
                    ?: throw IOException("Não foi possível ler o arquivo selecionado.")
                input.use { stream ->
                    val buffer = ByteArray(64 * 1024)
                    var sent = 0L
                    while (true) {
                        val read = stream.read(buffer)
                        if (read < 0) break
                        sink.write(buffer, 0, read)
                        sent += read
                        onProgress(sent, fileSize)
                    }
                }
            }
        }

        val multipart = MultipartBody.Builder()
            .setType(MultipartBody.FORM)
            .addFormDataPart("file", fileName, streamingBody)
            .build()

        val url = "${profile.activeEndpoint.trimEnd('/')}/api/v1/upload"
            .toHttpUrl()
            .newBuilder()
            .addQueryParameter("root", rootId)
            .addQueryParameter("path", parentRelPath)
            .build()

        val req = Request.Builder()
            .url(url)
            .header("Authorization", "Bearer ${profile.token}")
            .post(multipart)
            .build()

        client.newCall(req).execute().use { resp ->
            val text = resp.body?.string().orEmpty()
            if (!resp.isSuccessful) {
                throw ApiException(resp.code, parseApiError(text) ?: "Erro HTTP ${resp.code}")
            }
        }
    }

    suspend fun createFolder(
        profile: ServerProfile,
        rootId: String,
        parentRelPath: String,
        folderName: String
    ) = withContext(Dispatchers.IO) {
        val client = PinnedTlsClient.clientForEndpoint(profile.activeEndpoint, profile.certSha256, profile.trustSystemCa)
        val json = JSONObject().apply {
            put("root_id", rootId)
            put("parent_path", parentRelPath)
            put("name", folderName.trim())
        }
        val req = Request.Builder()
            .url("${profile.activeEndpoint.trimEnd('/')}/api/v1/mkdir")
            .header("Authorization", "Bearer ${profile.token}")
            .post(json.toString().toRequestBody(JSON_MEDIA))
            .build()
        client.newCall(req).execute().use { resp ->
            if (!resp.isSuccessful) {
                val text = resp.body?.string().orEmpty()
                throw ApiException(resp.code, parseApiError(text) ?: "Erro HTTP ${resp.code}")
            }
        }
    }

    suspend fun unpairBestEffort(profile: ServerProfile) = withContext(Dispatchers.IO) {
        runCatching {
            val client = PinnedTlsClient.clientForEndpoint(
                profile.activeEndpoint,
                profile.certSha256,
                profile.trustSystemCa,
                connectTimeoutSec = 3,
                readTimeoutSec = 5
            )
            val req = Request.Builder()
                .url("${profile.activeEndpoint.trimEnd('/')}/api/v1/unpair")
                .header("Authorization", "Bearer ${profile.token}")
                .post("".toRequestBody(null))
                .build()
            client.newCall(req).execute().close()
        }
    }

    private suspend fun streamCopy(
        input: java.io.InputStream,
        output: OutputStream,
        totalBytes: Long,
        onProgress: (Long, Long) -> Unit,
        maxLimit: Long = 0L
    ) {
        val buf = ByteArray(64 * 1024)
        var copied = 0L
        while (true) {
            currentCoroutineContext().ensureActive()
            val n = input.read(buf)
            if (n < 0) break
            copied += n
            if (maxLimit > 0 && copied > maxLimit) {
                throw IOException("Arquivo excede o limite de pré-visualização.")
            }
            output.write(buf, 0, n)
            onProgress(copied, totalBytes)
        }
        output.flush()
    }

    private fun uniqueLocalFile(dir: File, fileName: String): File {
        var candidate = File(dir, fileName)
        if (!candidate.exists()) return candidate
        val base = fileName.substringBeforeLast('.', fileName)
        val ext = fileName.substringAfterLast('.', "")
        var i = 2
        while (candidate.exists()) {
            val nextName = if (ext.isEmpty()) "${base}_$i" else "${base}_$i.$ext"
            candidate = File(dir, nextName)
            i++
        }
        return candidate
    }

    private fun parseServerInfo(obj: JSONObject): ServerInfo {
        val caps = obj.getJSONObject("capabilities")
        val rootsArr = obj.getJSONArray("roots")
        val roots = buildList {
            for (i in 0 until rootsArr.length()) {
                val r = rootsArr.getJSONObject(i)
                add(
                    SharedRoot(
                        id = r.getString("id"),
                        name = r.getString("name"),
                        readOnly = r.optBoolean("read_only", false)
                    )
                )
            }
        }
        return ServerInfo(
            serverId = obj.getString("server_id"),
            serverName = obj.getString("server_name"),
            os = obj.optString("os", ""),
            capabilities = ServerCapabilities(
                allowUpload = caps.optBoolean("allow_upload", false),
                allowMkdir = caps.optBoolean("allow_mkdir", false),
                allowRename = caps.optBoolean("allow_rename", false),
                allowDelete = caps.optBoolean("allow_delete", false),
                allowPowerCommands = caps.optBoolean("allow_power_commands", false),
                maxUploadBytes = caps.optLong("max_upload_bytes", 0L),
                maxZipBytes = caps.optLong("max_zip_bytes", 0L)
            ),
            roots = roots
        )
    }

    private fun parseEntries(obj: JSONObject): List<FileEntry> {
        val arr = obj.getJSONArray("entries")
        return buildList {
            for (i in 0 until arr.length()) {
                val item = arr.getJSONObject(i)
                add(
                    FileEntry(
                        name = item.getString("name"),
                        relPath = item.getString("rel_path"),
                        isDir = item.optBoolean("is_dir", false),
                        size = item.optLong("size", 0L),
                        modifiedAt = item.optString("modified_at").takeIf { it.isNotBlank() && it != "null" },
                        mimeType = item.optString("mime_type").takeIf { it.isNotBlank() && it != "null" }
                    )
                )
            }
        }
    }

    private fun parseApiError(text: String): String? {
        if (text.isBlank()) return null
        return try {
            JSONObject(text).optString("error").takeIf { it.isNotBlank() }
        } catch (_: Exception) {
            null
        }
    }

    companion object {
        private val JSON_MEDIA = "application/json; charset=utf-8".toMediaType()
    }
}

class ApiException(val statusCode: Int, override val message: String) : IOException(message)

class PinRequiredException(val serverName: String) : IOException("PIN exigido por $serverName")
