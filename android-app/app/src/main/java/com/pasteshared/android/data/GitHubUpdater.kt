package com.pasteshared.android.data

import android.content.Context
import com.pasteshared.android.BuildConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import okhttp3.Request
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.io.IOException

data class AppUpdateInfo(
    val currentVersion: String,
    val latestVersion: String,
    val updateAvailable: Boolean,
    val releaseUrl: String,
    val notes: String,
    val apkDownloadUrl: String?,
    val apkName: String?,
    val apkSize: Long
)

object GitHubUpdater {
    private const val LATEST_API = "https://api.github.com/repos/Gartuja/DockShared/releases/latest"

    fun isNewerVersion(current: String, latest: String): Boolean {
        val c = parseSemver(current)
        val l = parseSemver(latest)
        if (c == null || l == null) {
            return latest.trimStart('v', 'V') != current.trimStart('v', 'V')
        }
        for (i in 0..2) {
            if (l[i] > c[i]) return true
            if (l[i] < c[i]) return false
        }
        return false
    }

    private fun parseSemver(raw: String): List<Long>? {
        val clean = raw.trim().trimStart('v', 'V').substringBefore('-').substringBefore('+')
        val parts = clean.split('.')
        if (parts.isEmpty()) return null
        val nums = parts.map { it.toLongOrNull() ?: return null }
        return listOf(
            nums.getOrElse(0) { 0L },
            nums.getOrElse(1) { 0L },
            nums.getOrElse(2) { 0L }
        )
    }

    suspend fun checkForUpdate(): AppUpdateInfo = withContext(Dispatchers.IO) {
        val current = BuildConfig.VERSION_NAME
        val client = PinnedTlsClient.buildSystemCaClient(connectTimeoutSec = 10, readTimeoutSec = 20)
        val req = Request.Builder()
            .url(LATEST_API)
            .header("Accept", "application/vnd.github+json")
            .header("User-Agent", "PasteShared-Android/$current")
            .get()
            .build()

        client.newCall(req).execute().use { resp ->
            if (resp.code == 404) {
                return@withContext AppUpdateInfo(
                    currentVersion = current,
                    latestVersion = current,
                    updateAvailable = false,
                    releaseUrl = "https://github.com/Gartuja/DockShared/releases",
                    notes = "Nenhuma release publicada no GitHub ainda.",
                    apkDownloadUrl = null,
                    apkName = null,
                    apkSize = 0L
                )
            }
            if (!resp.isSuccessful) {
                throw IOException("GitHub respondeu HTTP ${resp.code}")
            }

            val obj = JSONObject(resp.body?.string().orEmpty())
            val tag = obj.optString("tag_name", current).trimStart('v', 'V')
            val htmlUrl = obj.optString("html_url", "https://github.com/Gartuja/DockShared/releases")
            val body = obj.optString("body", "")
            val assets = obj.optJSONArray("assets") ?: JSONArray()

            var chosenUrl: String? = null
            var chosenName: String? = null
            var chosenSize = 0L
            for (i in 0 until assets.length()) {
                val a = assets.getJSONObject(i)
                val name = a.optString("name", "")
                if (name.endsWith(".apk", ignoreCase = true)) {
                    val dl = a.optString("browser_download_url", "")
                    val sz = a.optLong("size", 0L)
                    if (chosenUrl == null || name.contains("release", ignoreCase = true)) {
                        chosenUrl = dl
                        chosenName = name
                        chosenSize = sz
                    }
                }
            }

            AppUpdateInfo(
                currentVersion = current,
                latestVersion = tag,
                updateAvailable = isNewerVersion(current, tag),
                releaseUrl = htmlUrl,
                notes = body,
                apkDownloadUrl = chosenUrl,
                apkName = chosenName,
                apkSize = chosenSize
            )
        }
    }

    suspend fun downloadUpdateApk(
        context: Context,
        downloadUrl: String,
        onProgress: (Long, Long) -> Unit
    ): File = withContext(Dispatchers.IO) {
        if (!downloadUrl.startsWith("https://github.com/") &&
            !downloadUrl.startsWith("https://objects.githubusercontent.com/") &&
            !downloadUrl.startsWith("https://release-assets.githubusercontent.com/")
        ) {
            throw SecurityException("URL de atualização não confiável.")
        }

        val updatesDir = File(context.cacheDir, "updates").apply { mkdirs() }
        updatesDir.listFiles()?.forEach { it.delete() }
        val target = File(updatesDir, "PasteShared-update.apk")

        val client = PinnedTlsClient.buildSystemCaClient(connectTimeoutSec = 10, readTimeoutSec = 120)
        val req = Request.Builder()
            .url(downloadUrl)
            .header("User-Agent", "PasteShared-Android/${BuildConfig.VERSION_NAME}")
            .get()
            .build()

        client.newCall(req).execute().use { resp ->
            if (!resp.isSuccessful) throw IOException("Erro no download (HTTP ${resp.code})")
            val body = resp.body ?: throw IOException("Resposta vazia")
            val total = body.contentLength()
            FileOutputStream(target).use { out ->
                val buf = ByteArray(64 * 1024)
                var copied = 0L
                val inp = body.byteStream()
                while (true) {
                    currentCoroutineContext().ensureActive()
                    val n = inp.read(buf)
                    if (n < 0) break
                    out.write(buf, 0, n)
                    copied += n
                    onProgress(copied, total)
                }
                out.flush()
            }
        }
        target
    }
}
