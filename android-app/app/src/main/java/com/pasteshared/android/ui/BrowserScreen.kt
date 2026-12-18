package com.pasteshared.android.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.pasteshared.android.R
import com.pasteshared.android.data.FileCategory
import com.pasteshared.android.data.FileEntry
import com.pasteshared.android.data.Formatters
import com.pasteshared.android.data.SharedRoot

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun BrowserScreen(
    state: VaultUiState,
    onDisconnect: () -> Unit,
    onRefresh: () -> Unit,
    onSelectRoot: (SharedRoot) -> Unit,
    onOpenFolder: (FileEntry) -> Unit,
    onNavigateBreadcrumb: (String) -> Unit,
    onSearch: (String) -> Unit,
    onClearSearch: () -> Unit,
    onSetSortMode: (SortMode) -> Unit,
    onDownloadEntry: (FileEntry, Boolean) -> Unit,
    onPreviewOrOpen: (FileEntry) -> Unit,
    onPickUploadFiles: () -> Unit,
    onCreateFolder: (String) -> Unit,
    onPowerCommand: (String) -> Unit,
    onCancelTransfer: () -> Unit,
    onDismissMessages: () -> Unit
) {
    val snackbarHostState = remember { SnackbarHostState() }
    var showSearchBar by remember { mutableStateOf(false) }
    var searchDraft by remember { mutableStateOf("") }
    var selectedEntry by remember { mutableStateOf<FileEntry?>(null) }
    var showMkdirDialog by remember { mutableStateOf(false) }
    var newFolderName by remember { mutableStateOf("") }
    var sortMenuExpanded by remember { mutableStateOf(false) }
    var showPowerMenuDialog by remember { mutableStateOf(false) }
    var pendingPowerAction by remember { mutableStateOf<Pair<String, String>?>(null) }

    val info = state.serverInfo
    val root = state.selectedRoot
    val canUpload = info?.capabilities?.allowUpload == true && root?.readOnly == false
    val canMkdir = info?.capabilities?.allowMkdir == true && root?.readOnly == false
    val canPower = info?.capabilities?.allowPowerCommands == true

    LaunchedEffect(state.snackbarMessage) {
        val msg = state.snackbarMessage
        if (!msg.isNullOrBlank()) {
            snackbarHostState.showSnackbar(msg)
            onDismissMessages()
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(
                            text = state.activeServer?.serverName ?: "Computador",
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = state.activeServer?.activeEndpoint?.removePrefix("https://").orEmpty(),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1
                        )
                    }
                },
                navigationIcon = {
                    IconButton(onClick = onDisconnect) {
                        Icon(painterResource(R.drawable.ic_back), contentDescription = "Voltar")
                    }
                },
                actions = {
                    if (canPower) {
                        IconButton(onClick = { showPowerMenuDialog = true }) {
                            Icon(
                                painter = painterResource(R.drawable.ic_power),
                                contentDescription = "Energia do PC",
                                tint = MaterialTheme.colorScheme.primary
                            )
                        }
                    }
                    if (canMkdir) {
                        IconButton(onClick = { showMkdirDialog = true }) {
                            Icon(painterResource(R.drawable.ic_add), contentDescription = "Nova pasta")
                        }
                    }
                    IconButton(onClick = {
                        showSearchBar = !showSearchBar
                        if (!showSearchBar) {
                            searchDraft = ""
                            onClearSearch()
                        }
                    }) {
                        Icon(painterResource(R.drawable.ic_search), contentDescription = "Buscar")
                    }
                    Box {
                        IconButton(onClick = { sortMenuExpanded = true }) {
                            Icon(painterResource(R.drawable.ic_more), contentDescription = "Ordenar")
                        }
                        DropdownMenu(
                            expanded = sortMenuExpanded,
                            onDismissRequest = { sortMenuExpanded = false }
                        ) {
                            SortMode.entries.forEach { mode ->
                                DropdownMenuItem(
                                    text = {
                                        val prefix = if (mode == state.sortMode) "✓ " else ""
                                        Text("${prefix}Ordenar por ${mode.label}")
                                    },
                                    onClick = {
                                        sortMenuExpanded = false
                                        onSetSortMode(mode)
                                    }
                                )
                            }
                        }
                    }
                    IconButton(onClick = onRefresh) {
                        Icon(painterResource(R.drawable.ic_refresh), contentDescription = "Atualizar")
                    }
                }
            )
        },
        floatingActionButton = {
            if (canUpload) {
                FloatingActionButton(onClick = onPickUploadFiles) {
                    Icon(painterResource(R.drawable.ic_upload), contentDescription = "Enviar arquivo para o PC")
                }
            }
        },
        snackbarHost = { SnackbarHost(snackbarHostState) }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
        ) {
            if (info != null && info.roots.isNotEmpty()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState())
                        .padding(horizontal = 12.dp, vertical = 4.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    info.roots.forEach { r ->
                        FilterChip(
                            selected = r.id == root?.id,
                            onClick = { onSelectRoot(r) },
                            label = { Text(r.name) }
                        )
                    }
                }
            }

            if (showSearchBar) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedTextField(
                        value = searchDraft,
                        onValueChange = { searchDraft = it },
                        label = { Text("Buscar arquivo nesta pasta...") },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                    Button(onClick = { onSearch(searchDraft) }) {
                        Text("Buscar")
                    }
                }
            }

            if (root != null) {
                BreadcrumbRow(
                    rootName = root.name,
                    relPath = state.currentPath,
                    isSearch = state.isSearchMode,
                    searchQuery = state.searchQuery,
                    readOnly = root.readOnly || info?.capabilities?.allowUpload != true,
                    onNavigate = onNavigateBreadcrumb
                )
            }

            state.transfer?.let { transfer ->
                TransferProgressCard(transfer = transfer, onCancel = onCancelTransfer)
            }

            state.errorBanner?.let { err ->
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 6.dp)
                ) {
                    Row(
                        modifier = Modifier.padding(12.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = err,
                            color = MaterialTheme.colorScheme.onErrorContainer,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.weight(1f)
                        )
                        TextButton(onClick = onDismissMessages) {
                            Text("OK")
                        }
                    }
                }
            }

            HorizontalDivider()

            when {
                state.isLoading -> {
                    Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                        CircularProgressIndicator()
                    }
                }
                info != null && info.roots.isEmpty() -> {
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(24.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            "Nenhuma pasta foi compartilhada no PC. Adicione pastas na janela do PasteShared no computador.",
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
                state.entries.isEmpty() -> {
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(24.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            if (state.isSearchMode) "Nenhum arquivo encontrado para '${state.searchQuery}'." else "Pasta vazia.",
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
                else -> {
                    LazyColumn(
                        contentPadding = PaddingValues(bottom = 88.dp)
                    ) {
                        items(state.entries, key = { "${it.isDir}:${it.relPath}" }) { entry ->
                            FileEntryRow(
                                entry = entry,
                                showRelPath = state.isSearchMode,
                                onClick = {
                                    if (entry.isDir) {
                                        onOpenFolder(entry)
                                    } else {
                                        selectedEntry = entry
                                    }
                                },
                                onMoreClick = { selectedEntry = entry }
                            )
                            HorizontalDivider(thickness = 0.5.dp)
                        }
                    }
                }
            }
        }
    }

    selectedEntry?.let { entry ->
        val category = Formatters.categorize(entry)
        val inAppLabel = when (category) {
            FileCategory.VIDEO -> "Assistir vídeo no app"
            FileCategory.AUDIO -> "Ouvir áudio no app"
            FileCategory.PDF -> "Abrir documento PDF no app"
            FileCategory.IMAGE -> "Visualizar imagem no app"
            FileCategory.CODE_OR_TEXT -> "Ler texto / código no app"
            else -> "Abrir com outro aplicativo"
        }
        val canPreviewInApp = category in setOf(
            FileCategory.VIDEO,
            FileCategory.AUDIO,
            FileCategory.PDF,
            FileCategory.IMAGE,
            FileCategory.CODE_OR_TEXT
        )

        ModalBottomSheet(onDismissRequest = { selectedEntry = null }) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = entry.name,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold
                )
                Text(
                    text = if (entry.isDir) {
                        "Pasta (${entry.relPath})"
                    } else {
                        "${Formatters.formatBytes(entry.size)} • ${Formatters.formatDateShort(entry.modifiedAt)}"
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(Modifier.height(4.dp))

                if (entry.isDir) {
                    Button(
                        onClick = {
                            selectedEntry = null
                            onOpenFolder(entry)
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Abrir pasta")
                    }
                    OutlinedButton(
                        onClick = {
                            selectedEntry = null
                            onDownloadEntry(entry, true)
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(painterResource(R.drawable.ic_download), contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                        Text("Baixar pasta inteira (.zip)")
                    }
                } else if (canPreviewInApp) {
                    Button(
                        onClick = {
                            selectedEntry = null
                            onPreviewOrOpen(entry)
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        val iconRes = when (category) {
                            FileCategory.VIDEO -> R.drawable.ic_video
                            FileCategory.AUDIO -> R.drawable.ic_audio
                            FileCategory.IMAGE -> R.drawable.ic_image
                            FileCategory.CODE_OR_TEXT -> R.drawable.ic_code
                            else -> R.drawable.ic_file
                        }
                        Icon(painterResource(iconRes), contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                        Text(inAppLabel)
                    }
                    OutlinedButton(
                        onClick = {
                            selectedEntry = null
                            onDownloadEntry(entry, false)
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(painterResource(R.drawable.ic_download), contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                        Text("Baixar para Downloads")
                    }
                } else {
                    Button(
                        onClick = {
                            selectedEntry = null
                            onDownloadEntry(entry, false)
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(painterResource(R.drawable.ic_download), contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                        Text("Baixar para Downloads")
                    }
                    OutlinedButton(
                        onClick = {
                            selectedEntry = null
                            onPreviewOrOpen(entry)
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(inAppLabel)
                    }
                }
                Spacer(Modifier.height(16.dp))
            }
        }
    }

    if (showMkdirDialog) {
        AlertDialog(
            onDismissRequest = { showMkdirDialog = false },
            title = { Text("Nova pasta no PC") },
            text = {
                OutlinedTextField(
                    value = newFolderName,
                    onValueChange = { newFolderName = it },
                    label = { Text("Nome da pasta") },
                    singleLine = true
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        val clean = newFolderName.trim()
                        showMkdirDialog = false
                        newFolderName = ""
                        if (clean.isNotEmpty()) onCreateFolder(clean)
                    }
                ) {
                    Text("Criar")
                }
            },
            dismissButton = {
                TextButton(onClick = { showMkdirDialog = false }) {
                    Text("Cancelar")
                }
            }
        )
    }

    if (showPowerMenuDialog) {
        AlertDialog(
            onDismissRequest = { showPowerMenuDialog = false },
            icon = { Icon(painterResource(R.drawable.ic_power), contentDescription = null) },
            title = { Text("Energia de ${info?.serverName ?: "PC"}") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "Escolha um comando remoto para enviar ao computador:",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    OutlinedButton(
                        onClick = {
                            showPowerMenuDialog = false
                            pendingPowerAction = "sleep" to "Suspender PC"
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Suspender (Sleep)")
                    }
                    OutlinedButton(
                        onClick = {
                            showPowerMenuDialog = false
                            pendingPowerAction = "hibernate" to "Hibernar PC"
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Hibernar")
                    }
                    Button(
                        onClick = {
                            showPowerMenuDialog = false
                            pendingPowerAction = "shutdown" to "Desligar PC"
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Desligar Computador")
                    }
                }
            },
            confirmButton = {},
            dismissButton = {
                TextButton(onClick = { showPowerMenuDialog = false }) {
                    Text("Fechar")
                }
            }
        )
    }

    pendingPowerAction?.let { (action, label) ->
        AlertDialog(
            onDismissRequest = { pendingPowerAction = null },
            title = { Text("Confirmar: $label?") },
            text = {
                Text(
                    "Esta ação será executada imediatamente no computador (${info?.serverName ?: "PC"}). Deseja continuar?"
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        pendingPowerAction = null
                        onPowerCommand(action)
                    },
                    colors = if (action == "shutdown") {
                        ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error)
                    } else {
                        ButtonDefaults.buttonColors()
                    }
                ) {
                    Text("Confirmar")
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingPowerAction = null }) {
                    Text("Cancelar")
                }
            }
        )
    }
}

@Composable
private fun BreadcrumbRow(
    rootName: String,
    relPath: String,
    isSearch: Boolean,
    searchQuery: String,
    readOnly: Boolean,
    onNavigate: (String) -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .horizontalScroll(rememberScrollState())
            .padding(horizontal = 12.dp, vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        AssistChip(
            onClick = { onNavigate("") },
            label = { Text(rootName) }
        )
        val segments = relPath.trim('/').split('/').filter { it.isNotEmpty() }
        var acc = ""
        segments.forEach { seg ->
            acc = if (acc.isEmpty()) seg else "$acc/$seg"
            val target = acc
            Text("/", color = MaterialTheme.colorScheme.onSurfaceVariant)
            AssistChip(
                onClick = { onNavigate(target) },
                label = { Text(seg) }
            )
        }
        if (isSearch) {
            Text(
                "  • Busca: \"$searchQuery\"",
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.primary
            )
        } else if (readOnly) {
            Text(
                "  • Somente leitura",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
private fun TransferProgressCard(
    transfer: TransferProgress,
    onCancel: () -> Unit
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer),
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 12.dp, vertical = 6.dp)
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = transfer.title,
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.Medium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                TextButton(onClick = onCancel) {
                    Text("Cancelar")
                }
            }
            if (transfer.totalBytes > 0L) {
                val fraction = (transfer.bytesTransferred.toFloat() / transfer.totalBytes.toFloat()).coerceIn(0f, 1f)
                LinearProgressIndicator(
                    progress = { fraction },
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    text = "${Formatters.formatBytes(transfer.bytesTransferred)} / ${Formatters.formatBytes(transfer.totalBytes)}",
                    style = MaterialTheme.typography.labelSmall
                )
            } else {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                Spacer(Modifier.height(4.dp))
                Text(
                    text = "${Formatters.formatBytes(transfer.bytesTransferred)} transferidos",
                    style = MaterialTheme.typography.labelSmall
                )
            }
        }
    }
}

@Composable
private fun FileEntryRow(
    entry: FileEntry,
    showRelPath: Boolean,
    onClick: () -> Unit,
    onMoreClick: () -> Unit
) {
    val category = Formatters.categorize(entry)
    val iconRes = when (category) {
        FileCategory.FOLDER -> R.drawable.ic_folder
        FileCategory.IMAGE -> R.drawable.ic_image
        FileCategory.VIDEO -> R.drawable.ic_video
        FileCategory.AUDIO -> R.drawable.ic_audio
        FileCategory.ARCHIVE -> R.drawable.ic_archive
        FileCategory.CODE_OR_TEXT -> R.drawable.ic_code
        FileCategory.PDF, FileCategory.OTHER -> R.drawable.ic_file
    }

    val iconTint = when (category) {
        FileCategory.FOLDER -> Color(0xFF2563EB)
        FileCategory.IMAGE -> Color(0xFF0D9488)
        FileCategory.VIDEO -> Color(0xFF7C3AED)
        FileCategory.AUDIO -> Color(0xFFD97706)
        FileCategory.ARCHIVE -> Color(0xFFEA580C)
        FileCategory.CODE_OR_TEXT -> Color(0xFF4F46E5)
        FileCategory.PDF -> Color(0xFFDC2626)
        FileCategory.OTHER -> MaterialTheme.colorScheme.onSurfaceVariant
    }

    ListItem(
        modifier = Modifier.clickable(onClick = onClick),
        leadingContent = {
            Box(
                modifier = Modifier
                    .size(42.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(iconTint.copy(alpha = 0.14f)),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    painter = painterResource(iconRes),
                    contentDescription = null,
                    tint = iconTint,
                    modifier = Modifier.size(22.dp)
                )
            }
        },
        headlineContent = {
            Text(
                text = entry.name,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        },
        supportingContent = {
            val meta = if (entry.isDir) {
                if (showRelPath) entry.relPath else "Pasta"
            } else {
                val base = "${Formatters.formatBytes(entry.size)}  •  ${Formatters.formatDateShort(entry.modifiedAt)}"
                if (showRelPath) "${entry.relPath} ($base)" else base
            }
            Text(
                text = meta,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                style = MaterialTheme.typography.bodySmall
            )
        },
        trailingContent = {
            IconButton(onClick = onMoreClick) {
                Icon(painterResource(R.drawable.ic_more), contentDescription = "Ações")
            }
        }
    )
}
