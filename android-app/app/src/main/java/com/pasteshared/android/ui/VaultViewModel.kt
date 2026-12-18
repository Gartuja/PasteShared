package com.pasteshared.android.ui

import android.app.Application
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import android.provider.OpenableColumns
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.pasteshared.android.PasteSharedApp
import com.pasteshared.android.data.AndroidTailscaleState
import com.pasteshared.android.data.AppUpdateInfo
import com.pasteshared.android.data.FileCategory
import com.pasteshared.android.data.FileEntry
import com.pasteshared.android.data.Formatters
import com.pasteshared.android.data.GitHubUpdater
import com.pasteshared.android.data.PinRequiredException
import com.pasteshared.android.data.ServerInfo
import com.pasteshared.android.data.ServerProfile
import com.pasteshared.android.data.SharedRoot
import com.pasteshared.android.data.TailscaleHelper
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import java.io.File

enum class SortMode(val label: String) {
    NAME("Nome"),
    SIZE("Tamanho"),
    DATE("Data")
}

data class TransferProgress(
    val title: String,
    val bytesTransferred: Long,
    val totalBytes: Long,
    val isUpload: Boolean
)

sealed interface PreviewContent {
    data class Text(val fileName: String, val content: String) : PreviewContent
    data class Image(val fileName: String, val bitmap: Bitmap) : PreviewContent
    data class Pdf(val fileName: String, val file: File) : PreviewContent
    data class Video(
        val fileName: String,
        val streamUrl: String,
        val authHeader: String,
        val client: OkHttpClient
    ) : PreviewContent
    data class Audio(
        val fileName: String,
        val streamUrl: String,
        val authHeader: String,
        val client: OkHttpClient
    ) : PreviewContent
}

data class VaultUiState(
    val isLocked: Boolean = false,
    val biometricEnabled: Boolean = false,
    val screenShieldEnabled: Boolean = false,
    val servers: List<ServerProfile> = emptyList(),
    val activeServer: ServerProfile? = null,
    val serverInfo: ServerInfo? = null,
    val selectedRoot: SharedRoot? = null,
    val currentPath: String = "",
    val entries: List<FileEntry> = emptyList(),
    val isLoading: Boolean = false,
    val isPairing: Boolean = false,
    val pairingRequiresPinPrompt: Boolean = false,
    val tailscaleState: AndroidTailscaleState = AndroidTailscaleState(false, false),
    val probedFingerprint: String? = null,
    val searchQuery: String = "",
    val isSearchMode: Boolean = false,
    val sortMode: SortMode = SortMode.NAME,
    val transfer: TransferProgress? = null,
    val preview: PreviewContent? = null,
    val isCheckingUpdate: Boolean = false,
    val updateInfo: AppUpdateInfo? = null,
    val updateDownloadBytes: Long = 0L,
    val updateDownloadTotal: Long = 0L,
    val isDownloadingUpdate: Boolean = false,
    val errorBanner: String? = null,
    val snackbarMessage: String? = null
)

class VaultViewModel(application: Application) : AndroidViewModel(application) {
    private val app = application as PasteSharedApp
    private val storage = app.storage
    private val repo = app.repository

    private val _state = MutableStateFlow(
        VaultUiState(
            isLocked = storage.isBiometricEnabled(),
            biometricEnabled = storage.isBiometricEnabled(),
            screenShieldEnabled = storage.isScreenShieldEnabled(),
            servers = storage.loadServers(),
            tailscaleState = TailscaleHelper.checkState(application)
        )
    )
    val state: StateFlow<VaultUiState> = _state.asStateFlow()

    private var activeTransferJob: Job? = null

    fun unlock() {
        _state.update { it.copy(isLocked = false) }
    }

    fun setBiometricEnabled(enabled: Boolean) {
        storage.setBiometricEnabled(enabled)
        _state.update { it.copy(biometricEnabled = enabled) }
    }

    fun setScreenShieldEnabled(enabled: Boolean) {
        storage.setScreenShieldEnabled(enabled)
        _state.update { it.copy(screenShieldEnabled = enabled) }
    }

    fun clearMessages() {
        _state.update { it.copy(errorBanner = null, snackbarMessage = null) }
    }

    fun refreshTailscaleState() {
        _state.update { it.copy(tailscaleState = TailscaleHelper.checkState(app)) }
    }

    fun clearProbedFingerprint() {
        _state.update { it.copy(probedFingerprint = null, pairingRequiresPinPrompt = false) }
    }

    fun checkForUpdates() {
        viewModelScope.launch {
            _state.update { it.copy(isCheckingUpdate = true, errorBanner = null) }
            try {
                val info = GitHubUpdater.checkForUpdate()
                if (info.updateAvailable) {
                    _state.update { it.copy(isCheckingUpdate = false, updateInfo = info) }
                } else {
                    _state.update {
                        it.copy(
                            isCheckingUpdate = false,
                            updateInfo = null,
                            snackbarMessage = "PasteShared já está atualizado (v${info.currentVersion})."
                        )
                    }
                }
            } catch (e: Exception) {
                _state.update {
                    it.copy(
                        isCheckingUpdate = false,
                        errorBanner = "Erro ao buscar atualizações: ${e.message}"
                    )
                }
            }
        }
    }

    fun dismissUpdateDialog() {
        _state.update { it.copy(updateInfo = null, isDownloadingUpdate = false) }
    }

    fun downloadAndInstallUpdate(onApkReady: (File) -> Unit) {
        val url = _state.value.updateInfo?.apkDownloadUrl ?: return
        viewModelScope.launch {
            _state.update {
                it.copy(isDownloadingUpdate = true, updateDownloadBytes = 0L, updateDownloadTotal = -1L)
            }
            try {
                val apkFile = GitHubUpdater.downloadUpdateApk(app, url) { read, total ->
                    _state.update { st ->
                        st.copy(updateDownloadBytes = read, updateDownloadTotal = total)
                    }
                }
                _state.update { it.copy(isDownloadingUpdate = false, updateInfo = null) }
                onApkReady(apkFile)
            } catch (e: Exception) {
                _state.update {
                    it.copy(
                        isDownloadingUpdate = false,
                        errorBanner = "Erro ao baixar atualização: ${e.message}"
                    )
                }
            }
        }
    }

    fun pairWithShortCode(
        rawCode: String,
        pin: String?,
        deviceName: String,
        onPaired: (ServerProfile) -> Unit
    ) {
        viewModelScope.launch {
            _state.update { it.copy(isPairing = true, errorBanner = null) }
            try {
                val profile = repo.pairWithShortCode(rawCode, pin, deviceName)
                val updatedList = storage.upsertServer(profile)
                _state.update {
                    it.copy(
                        isPairing = false,
                        pairingRequiresPinPrompt = false,
                        servers = updatedList,
                        snackbarMessage = "Conectado ao PC '${profile.serverName}'!"
                    )
                }
                onPaired(profile)
            } catch (_: PinRequiredException) {
                _state.update {
                    it.copy(
                        isPairing = false,
                        pairingRequiresPinPrompt = true,
                        errorBanner = "Este PC exige um PIN adicional. Digite o PIN abaixo e toque em Conectar novamente."
                    )
                }
            } catch (e: Exception) {
                _state.update {
                    it.copy(
                        isPairing = false,
                        errorBanner = e.message ?: "Não foi possível conectar com esse código."
                    )
                }
            }
        }
    }

    fun probeManualEndpoint(rawUrl: String) {
        val normalized = Formatters.normalizeHttpsUrl(rawUrl)
        if (normalized == null) {
            _state.update {
                it.copy(errorBanner = "Informe um endereço válido (ex: 100.64.0.10:8443 ou https://meu-pc.duckdns.org:8443).")
            }
            return
        }
        viewModelScope.launch {
            _state.update { it.copy(isPairing = true, errorBanner = null, probedFingerprint = null) }
            try {
                val fp = repo.probeFingerprint(normalized)
                _state.update { it.copy(isPairing = false, probedFingerprint = fp) }
            } catch (e: Exception) {
                _state.update {
                    it.copy(
                        isPairing = false,
                        errorBanner = "Não foi possível consultar o servidor: ${e.message}"
                    )
                }
            }
        }
    }

    fun pairServer(
        endpoints: List<String>,
        pairingCode: String,
        pin: String,
        fingerprintSha256: String,
        deviceName: String,
        trustSystemCa: Boolean = false,
        onPaired: (ServerProfile) -> Unit
    ) {
        viewModelScope.launch {
            _state.update { it.copy(isPairing = true, errorBanner = null) }
            try {
                val profile = repo.pairServer(
                    endpoints = endpoints,
                    pairingCode = pairingCode,
                    pin = pin,
                    certSha256 = fingerprintSha256,
                    deviceName = deviceName,
                    trustSystemCa = trustSystemCa
                )
                val updatedList = storage.upsertServer(profile)
                _state.update {
                    it.copy(
                        isPairing = false,
                        servers = updatedList,
                        probedFingerprint = null,
                        snackbarMessage = "Computador '${profile.serverName}' conectado com sucesso!"
                    )
                }
                onPaired(profile)
            } catch (e: Exception) {
                _state.update {
                    it.copy(
                        isPairing = false,
                        errorBanner = e.message ?: "Falha ao conectar ao computador."
                    )
                }
            }
        }
    }

    fun removeServer(profile: ServerProfile) {
        viewModelScope.launch {
            repo.unpairBestEffort(profile)
            val updated = storage.removeServer(profile.serverId)
            _state.update {
                val wasActive = it.activeServer?.serverId == profile.serverId
                it.copy(
                    servers = updated,
                    activeServer = if (wasActive) null else it.activeServer,
                    serverInfo = if (wasActive) null else it.serverInfo,
                    entries = if (wasActive) emptyList() else it.entries,
                    snackbarMessage = "Computador '${profile.serverName}' removido."
                )
            }
        }
    }

    fun connectToServer(profile: ServerProfile) {
        viewModelScope.launch {
            _state.update {
                it.copy(
                    isLoading = true,
                    errorBanner = null,
                    activeServer = profile,
                    serverInfo = null,
                    entries = emptyList(),
                    currentPath = "",
                    isSearchMode = false,
                    searchQuery = ""
                )
            }
            try {
                val (workingEp, info) = repo.connectAndFetchInfo(profile)
                val updatedProfile = if (workingEp != profile.activeEndpoint) {
                    val p = profile.copy(activeEndpoint = workingEp)
                    storage.upsertServer(p)
                    p
                } else {
                    profile
                }
                val firstRoot = info.roots.firstOrNull()
                val initialEntries = if (firstRoot != null) {
                    sortEntries(repo.listDirectory(updatedProfile, firstRoot.id, ""), _state.value.sortMode)
                } else {
                    emptyList()
                }
                _state.update {
                    it.copy(
                        isLoading = false,
                        servers = storage.loadServers(),
                        activeServer = updatedProfile,
                        serverInfo = info,
                        selectedRoot = firstRoot,
                        currentPath = "",
                        entries = initialEntries
                    )
                }
            } catch (e: Exception) {
                _state.update {
                    it.copy(
                        isLoading = false,
                        errorBanner = e.message ?: "Erro ao conectar ao PC."
                    )
                }
            }
        }
    }

    fun switchEndpoint(profile: ServerProfile, endpoint: String) {
        val updated = profile.copy(activeEndpoint = endpoint)
        val list = storage.upsertServer(updated)
        _state.update { it.copy(servers = list, activeServer = updated) }
        connectToServer(updated)
    }

    fun disconnectServer() {
        activeTransferJob?.cancel()
        _state.update {
            it.copy(
                activeServer = null,
                serverInfo = null,
                selectedRoot = null,
                currentPath = "",
                entries = emptyList(),
                isSearchMode = false,
                searchQuery = "",
                errorBanner = null
            )
        }
    }

    fun selectRoot(root: SharedRoot) {
        loadDirectory(root, "")
    }

    fun openFolder(entry: FileEntry) {
        val root = _state.value.selectedRoot ?: return
        loadDirectory(root, entry.relPath)
    }

    fun navigateBreadcrumb(relPath: String) {
        val root = _state.value.selectedRoot ?: return
        loadDirectory(root, relPath)
    }

    fun navigateUp(): Boolean {
        val current = _state.value
        if (current.isSearchMode) {
            clearSearch()
            return true
        }
        val path = current.currentPath.trim('/')
        if (path.isEmpty()) return false
        val parent = if (path.contains('/')) path.substringBeforeLast('/') else ""
        val root = current.selectedRoot ?: return false
        loadDirectory(root, parent)
        return true
    }

    fun refresh() {
        val current = _state.value
        val root = current.selectedRoot ?: run {
            current.activeServer?.let { connectToServer(it) }
            return
        }
        if (current.isSearchMode && current.searchQuery.isNotBlank()) {
            runSearch(current.searchQuery)
        } else {
            loadDirectory(root, current.currentPath)
        }
    }

    fun setSortMode(mode: SortMode) {
        _state.update { st ->
            st.copy(sortMode = mode, entries = sortEntries(st.entries, mode))
        }
    }

    private fun sortEntries(items: List<FileEntry>, mode: SortMode): List<FileEntry> {
        return items.sortedWith(
            compareBy<FileEntry> { !it.isDir }.thenComparator { a, b ->
                when (mode) {
                    SortMode.NAME -> a.name.lowercase().compareTo(b.name.lowercase())
                    SortMode.SIZE -> b.size.compareTo(a.size)
                    SortMode.DATE -> (b.modifiedAt ?: "").compareTo(a.modifiedAt ?: "")
                }
            }
        )
    }

    private fun loadDirectory(root: SharedRoot, relPath: String) {
        val server = _state.value.activeServer ?: return
        viewModelScope.launch {
            _state.update {
                it.copy(
                    isLoading = true,
                    errorBanner = null,
                    selectedRoot = root,
                    currentPath = relPath,
                    isSearchMode = false,
                    searchQuery = ""
                )
            }
            try {
                val items = sortEntries(repo.listDirectory(server, root.id, relPath), _state.value.sortMode)
                _state.update { it.copy(isLoading = false, entries = items) }
            } catch (e: Exception) {
                _state.update {
                    it.copy(
                        isLoading = false,
                        errorBanner = e.message ?: "Erro ao listar pasta."
                    )
                }
            }
        }
    }

    fun runSearch(query: String) {
        val server = _state.value.activeServer ?: return
        val root = _state.value.selectedRoot ?: return
        val cleanQ = query.trim()
        if (cleanQ.isEmpty()) {
            clearSearch()
            return
        }
        viewModelScope.launch {
            _state.update {
                it.copy(
                    isLoading = true,
                    errorBanner = null,
                    isSearchMode = true,
                    searchQuery = cleanQ
                )
            }
            try {
                val results = repo.searchFiles(server, root.id, _state.value.currentPath, cleanQ)
                _state.update { it.copy(isLoading = false, entries = results) }
            } catch (e: Exception) {
                _state.update {
                    it.copy(isLoading = false, errorBanner = e.message ?: "Erro na busca.")
                }
            }
        }
    }

    fun clearSearch() {
        val root = _state.value.selectedRoot ?: return
        loadDirectory(root, _state.value.currentPath)
    }

    fun sendPowerCommand(action: String) {
        val server = _state.value.activeServer ?: return
        viewModelScope.launch {
            try {
                repo.sendPowerCommand(server, action)
                val label = when (action) {
                    "shutdown" -> "Desligamento enviado para o PC!"
                    "hibernate" -> "Hibernação enviada para o PC!"
                    "sleep" -> "Suspensão enviada para o PC!"
                    else -> "Comando enviado!"
                }
                _state.update { it.copy(snackbarMessage = label) }
            } catch (e: Exception) {
                _state.update { it.copy(errorBanner = e.message ?: "Falha ao enviar comando.") }
            }
        }
    }

    fun downloadEntry(entry: FileEntry, asZip: Boolean = entry.isDir) {
        val server = _state.value.activeServer ?: return
        val root = _state.value.selectedRoot ?: return
        activeTransferJob?.cancel()
        activeTransferJob = viewModelScope.launch {
            val label = if (asZip) "${entry.name}.zip" else entry.name
            _state.update {
                it.copy(
                    transfer = TransferProgress(label, 0L, if (asZip) -1L else entry.size, isUpload = false),
                    errorBanner = null
                )
            }
            try {
                val savedPath = repo.downloadToDownloads(server, root.id, entry, asZip) { read, total ->
                    _state.update { st ->
                        st.copy(transfer = st.transfer?.copy(bytesTransferred = read, totalBytes = total))
                    }
                }
                _state.update {
                    it.copy(
                        transfer = null,
                        snackbarMessage = "Arquivo salvo em: $savedPath"
                    )
                }
            } catch (_: CancellationException) {
                _state.update { it.copy(transfer = null, snackbarMessage = "Download cancelado.") }
            } catch (e: Exception) {
                _state.update {
                    it.copy(transfer = null, errorBanner = "Erro no download: ${e.message}")
                }
            }
        }
    }

    fun previewOrOpenEntry(entry: FileEntry, onOpenExternal: (File, String) -> Unit) {
        val server = _state.value.activeServer ?: return
        val root = _state.value.selectedRoot ?: return
        val category = Formatters.categorize(entry)

        // Videos and Audios stream directly inside the app via Media3 ExoPlayer + OkHttp TLS!
        if (category == FileCategory.VIDEO) {
            val streamUrl = repo.buildDownloadUrl(server, root.id, entry.relPath)
            val client = repo.buildStreamClient(server)
            _state.update {
                it.copy(
                    preview = PreviewContent.Video(
                        fileName = entry.name,
                        streamUrl = streamUrl,
                        authHeader = "Bearer ${server.token}",
                        client = client
                    )
                )
            }
            return
        }

        if (category == FileCategory.AUDIO) {
            val streamUrl = repo.buildDownloadUrl(server, root.id, entry.relPath)
            val client = repo.buildStreamClient(server)
            _state.update {
                it.copy(
                    preview = PreviewContent.Audio(
                        fileName = entry.name,
                        streamUrl = streamUrl,
                        authHeader = "Bearer ${server.token}",
                        client = client
                    )
                )
            }
            return
        }

        activeTransferJob?.cancel()
        activeTransferJob = viewModelScope.launch {
            val isQuickText = category == FileCategory.CODE_OR_TEXT && entry.size <= 1024 * 1024L
            val isQuickImage = category == FileCategory.IMAGE && entry.size <= 20 * 1024 * 1024L
            val isPdf = category == FileCategory.PDF && entry.size <= 80 * 1024 * 1024L

            _state.update {
                it.copy(
                    transfer = TransferProgress("Abrindo ${entry.name}", 0L, entry.size, isUpload = false),
                    errorBanner = null
                )
            }
            try {
                val limit = when {
                    isQuickText -> 1024 * 1024L
                    isQuickImage -> 20 * 1024 * 1024L
                    isPdf -> 80 * 1024 * 1024L
                    else -> 0L
                }
                val cached = repo.downloadToCacheFile(server, root.id, entry, limit) { read, total ->
                    _state.update { st ->
                        st.copy(transfer = st.transfer?.copy(bytesTransferred = read, totalBytes = total))
                    }
                }
                when {
                    isQuickText -> {
                        val text = withContext(Dispatchers.IO) { cached.readText(Charsets.UTF_8) }
                        _state.update {
                            it.copy(transfer = null, preview = PreviewContent.Text(entry.name, text))
                        }
                    }
                    isPdf -> {
                        _state.update {
                            it.copy(transfer = null, preview = PreviewContent.Pdf(entry.name, cached))
                        }
                    }
                    isQuickImage -> {
                        val bmp = withContext(Dispatchers.IO) { decodeSampledBitmap(cached, 1800, 1800) }
                        if (bmp != null) {
                            _state.update {
                                it.copy(transfer = null, preview = PreviewContent.Image(entry.name, bmp))
                            }
                        } else {
                            _state.update { it.copy(transfer = null) }
                            onOpenExternal(cached, entry.mimeType ?: "image/*")
                        }
                    }
                    else -> {
                        _state.update { it.copy(transfer = null) }
                        onOpenExternal(cached, entry.mimeType ?: "application/octet-stream")
                    }
                }
            } catch (_: CancellationException) {
                _state.update { it.copy(transfer = null) }
            } catch (e: Exception) {
                _state.update {
                    it.copy(transfer = null, errorBanner = "Falha ao abrir arquivo: ${e.message}")
                }
            }
        }
    }

    fun closePreview() {
        _state.update { it.copy(preview = null) }
    }

    fun cancelTransfer() {
        activeTransferJob?.cancel()
        _state.update { it.copy(transfer = null) }
    }

    fun uploadUris(uris: List<Uri>) {
        if (uris.isEmpty()) return
        val server = _state.value.activeServer ?: return
        val root = _state.value.selectedRoot ?: return
        val destPath = _state.value.currentPath

        activeTransferJob?.cancel()
        activeTransferJob = viewModelScope.launch {
            try {
                for ((idx, uri) in uris.withIndex()) {
                    val (name, size) = queryUriMeta(uri)
                    val title = if (uris.size > 1) "Enviando (${idx + 1}/${uris.size}) $name" else "Enviando $name"
                    _state.update {
                        it.copy(
                            transfer = TransferProgress(title, 0L, size, isUpload = true),
                            errorBanner = null
                        )
                    }
                    repo.uploadFromUri(server, root.id, destPath, uri, name, size) { sent, total ->
                        _state.update { st ->
                            st.copy(transfer = st.transfer?.copy(bytesTransferred = sent, totalBytes = total))
                        }
                    }
                }
                _state.update {
                    it.copy(
                        transfer = null,
                        snackbarMessage = if (uris.size == 1) "Arquivo enviado para o PC!" else "${uris.size} arquivos enviados para o PC!"
                    )
                }
                refresh()
            } catch (_: CancellationException) {
                _state.update { it.copy(transfer = null, snackbarMessage = "Envio cancelado.") }
            } catch (e: Exception) {
                _state.update {
                    it.copy(transfer = null, errorBanner = "Erro no envio: ${e.message}")
                }
            }
        }
    }

    fun createFolder(name: String) {
        val server = _state.value.activeServer ?: return
        val root = _state.value.selectedRoot ?: return
        val currentPath = _state.value.currentPath
        viewModelScope.launch {
            _state.update { it.copy(isLoading = true, errorBanner = null) }
            try {
                repo.createFolder(server, root.id, currentPath, name)
                _state.update { it.copy(snackbarMessage = "Pasta '$name' criada no PC.") }
                loadDirectory(root, currentPath)
            } catch (e: Exception) {
                _state.update { it.copy(isLoading = false, errorBanner = e.message ?: "Erro ao criar pasta.") }
            }
        }
    }

    private fun queryUriMeta(uri: Uri): Pair<String, Long> {
        var name = "arquivo_${System.currentTimeMillis()}"
        var size = -1L
        app.contentResolver.query(uri, null, null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) {
                val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (nameIdx >= 0) {
                    cursor.getString(nameIdx)?.takeIf { it.isNotBlank() }?.let { name = it }
                }
                val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) {
                    size = cursor.getLong(sizeIdx)
                }
            }
        }
        return name to size
    }

    private fun decodeSampledBitmap(file: File, reqWidth: Int, reqHeight: Int): Bitmap? {
        val opts = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeFile(file.absolutePath, opts)
        var inSampleSize = 1
        if (opts.outHeight > reqHeight || opts.outWidth > reqWidth) {
            val halfH = opts.outHeight / 2
            val halfW = opts.outWidth / 2
            while ((halfH / inSampleSize) >= reqHeight && (halfW / inSampleSize) >= reqWidth) {
                inSampleSize *= 2
            }
        }
        val decodeOpts = BitmapFactory.Options().apply { this.inSampleSize = inSampleSize }
        return BitmapFactory.decodeFile(file.absolutePath, decodeOpts)
    }
}
