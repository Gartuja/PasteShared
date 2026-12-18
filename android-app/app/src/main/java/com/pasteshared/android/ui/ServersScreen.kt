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
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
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
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.pasteshared.android.BuildConfig
import com.pasteshared.android.R
import com.pasteshared.android.data.Formatters
import com.pasteshared.android.data.ServerProfile

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ServersScreen(
    state: VaultUiState,
    onAddServer: () -> Unit,
    onOpenTailscale: () -> Unit,
    onRefreshTailscale: () -> Unit,
    onCheckUpdates: () -> Unit,
    onDownloadUpdate: () -> Unit,
    onDismissUpdate: () -> Unit,
    onConnect: (ServerProfile) -> Unit,
    onSwitchEndpoint: (ServerProfile, String) -> Unit,
    onRemoveServer: (ServerProfile) -> Unit,
    onToggleBiometric: (Boolean) -> Unit,
    onToggleScreenShield: (Boolean) -> Unit,
    onDismissMessages: () -> Unit
) {
    val snackbarHostState = remember { SnackbarHostState() }
    var showSecurityDialog by remember { mutableStateOf(false) }
    var serverToDelete by remember { mutableStateOf<ServerProfile?>(null) }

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
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .size(34.dp)
                                .clip(RoundedCornerShape(10.dp))
                                .background(MaterialTheme.colorScheme.primaryContainer),
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(
                                painter = painterResource(R.drawable.ic_folder),
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(19.dp)
                            )
                        }
                        Spacer(Modifier.width(10.dp))
                        Column {
                            Text("PasteShared", fontWeight = FontWeight.Bold)
                            Text(
                                "v${BuildConfig.VERSION_NAME} • Pastas remotas seguras",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                },
                actions = {
                    IconButton(onClick = onCheckUpdates, enabled = !state.isCheckingUpdate) {
                        if (state.isCheckingUpdate) {
                            CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                        } else {
                            Icon(
                                painter = painterResource(R.drawable.ic_update),
                                contentDescription = "Buscar atualizações"
                            )
                        }
                    }
                    IconButton(onClick = { showSecurityDialog = true }) {
                        Icon(
                            painter = painterResource(R.drawable.ic_settings),
                            contentDescription = "Configurações"
                        )
                    }
                }
            )
        },
        floatingActionButton = {
            ExtendedFloatingActionButton(
                onClick = onAddServer,
                icon = { Icon(painterResource(R.drawable.ic_add), contentDescription = null) },
                text = { Text("Conectar PC") }
            )
        },
        snackbarHost = { SnackbarHost(snackbarHostState) }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
        ) {
            Box(modifier = Modifier.padding(horizontal = 16.dp, vertical = 6.dp)) {
                TailscaleBannerCard(
                    tailscale = state.tailscaleState,
                    onAction = onOpenTailscale,
                    onRefresh = onRefreshTailscale
                )
            }

            state.errorBanner?.let { err ->
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 6.dp)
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

            if (state.servers.isEmpty()) {
                EmptyServersOnboarding(onAddServer = onAddServer)
            } else {
                LazyColumn(
                    contentPadding = PaddingValues(16.dp, 8.dp, 16.dp, 96.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    items(state.servers, key = { it.serverId }) { server ->
                        ServerCard(
                            server = server,
                            onConnect = { onConnect(server) },
                            onSwitchEndpoint = { ep -> onSwitchEndpoint(server, ep) },
                            onRemove = { serverToDelete = server }
                        )
                    }
                }
            }
        }
    }

    state.updateInfo?.let { upd ->
        AlertDialog(
            onDismissRequest = { if (!state.isDownloadingUpdate) onDismissUpdate() },
            title = { Text("Atualização disponível (v${upd.latestVersion})") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("Versão atual: v${upd.currentVersion}\nNova versão: v${upd.latestVersion}")
                    if (upd.notes.isNotBlank()) {
                        Text(
                            text = upd.notes.take(300),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    if (state.isDownloadingUpdate) {
                        if (state.updateDownloadTotal > 0) {
                            val frac = (state.updateDownloadBytes.toFloat() / state.updateDownloadTotal).coerceIn(0f, 1f)
                            LinearProgressIndicator(progress = { frac }, modifier = Modifier.fillMaxWidth())
                            Text(
                                "${Formatters.formatBytes(state.updateDownloadBytes)} / ${Formatters.formatBytes(state.updateDownloadTotal)}",
                                style = MaterialTheme.typography.labelSmall
                            )
                        } else {
                            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                        }
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = onDownloadUpdate,
                    enabled = !state.isDownloadingUpdate && upd.apkDownloadUrl != null
                ) {
                    Text(if (state.isDownloadingUpdate) "Baixando..." else "Baixar e Instalar")
                }
            },
            dismissButton = {
                TextButton(
                    onClick = onDismissUpdate,
                    enabled = !state.isDownloadingUpdate
                ) {
                    Text("Depois")
                }
            }
        )
    }

    serverToDelete?.let { target ->
        AlertDialog(
            onDismissRequest = { serverToDelete = null },
            title = { Text("Remover computador?") },
            text = {
                Text("O token de acesso para '${target.serverName}' será revogado neste celular.")
            },
            confirmButton = {
                Button(onClick = {
                    serverToDelete = null
                    onRemoveServer(target)
                }) {
                    Text("Remover")
                }
            },
            dismissButton = {
                TextButton(onClick = { serverToDelete = null }) {
                    Text("Cancelar")
                }
            }
        )
    }

    if (showSecurityDialog) {
        AlertDialog(
            onDismissRequest = { showSecurityDialog = false },
            title = { Text("Configurações e Segurança") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Bloqueio biométrico", style = MaterialTheme.typography.titleSmall)
                            Text(
                                "Exigir digital, rosto ou senha do aparelho ao abrir o PasteShared.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Switch(
                            checked = state.biometricEnabled,
                            onCheckedChange = onToggleBiometric
                        )
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Bloquear capturas de tela", style = MaterialTheme.typography.titleSmall)
                            Text(
                                "Ativa FLAG_SECURE contra prints e oculta o conteúdo nos apps recentes.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Switch(
                            checked = state.screenShieldEnabled,
                            onCheckedChange = onToggleScreenShield
                        )
                    }

                    Button(
                        onClick = {
                            showSecurityDialog = false
                            onCheckUpdates()
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Buscar atualizações no GitHub")
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showSecurityDialog = false }) {
                    Text("Fechar")
                }
            }
        )
    }
}

@Composable
private fun EmptyServersOnboarding(onAddServer: () -> Unit) {
    Box(
        modifier = Modifier
            .fillMaxSize()
            .padding(20.dp),
        contentAlignment = Alignment.Center
    ) {
        ElevatedCard(
            shape = RoundedCornerShape(22.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.padding(22.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Box(
                    modifier = Modifier
                        .size(48.dp)
                        .clip(RoundedCornerShape(14.dp))
                        .background(MaterialTheme.colorScheme.primaryContainer),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        painter = painterResource(R.drawable.ic_computer),
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(26.dp)
                    )
                }
                Text(
                    "Acesse seu computador de qualquer lugar",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    "• Abra o pasteshared.exe no PC (Windows ou Linux).\n" +
                        "• Escolha como conectar: Tailscale (recomendado), Túnel Cloudflare (sem VPN no celular), Wi-Fi Local ou DDNS.\n" +
                        "• Assista vídeos, ouça áudios e abra documentos direto no app.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(Modifier.height(4.dp))
                Button(
                    onClick = onAddServer,
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                ) {
                    Text("Conectar meu computador")
                }
            }
        }
    }
}

@Composable
private fun ServerCard(
    server: ServerProfile,
    onConnect: () -> Unit,
    onSwitchEndpoint: (String) -> Unit,
    onRemove: () -> Unit
) {
    var menuExpanded by remember { mutableStateOf(false) }
    val activeLabel = Formatters.classifyEndpointLabel(server.activeEndpoint)

    ElevatedCard(
        shape = RoundedCornerShape(18.dp),
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onConnect)
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(44.dp)
                        .clip(RoundedCornerShape(12.dp))
                        .background(MaterialTheme.colorScheme.primaryContainer),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        painter = painterResource(R.drawable.ic_computer),
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary
                    )
                }
                Spacer(Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = server.serverName,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = server.activeEndpoint.removePrefix("https://"),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Box {
                    IconButton(onClick = { menuExpanded = true }) {
                        Icon(painterResource(R.drawable.ic_more), contentDescription = "Opções")
                    }
                    DropdownMenu(
                        expanded = menuExpanded,
                        onDismissRequest = { menuExpanded = false }
                    ) {
                        server.endpoints.forEach { ep ->
                            DropdownMenuItem(
                                text = { Text("${Formatters.classifyEndpointLabel(ep)}: ${ep.removePrefix("https://")}") },
                                onClick = {
                                    menuExpanded = false
                                    onSwitchEndpoint(ep)
                                }
                            )
                        }
                        DropdownMenuItem(
                            text = { Text("Remover PC", color = MaterialTheme.colorScheme.error) },
                            onClick = {
                                menuExpanded = false
                                onRemove()
                            }
                        )
                    }
                }
            }

            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.horizontalScroll(rememberScrollState())
            ) {
                Surface(
                    color = MaterialTheme.colorScheme.secondaryContainer,
                    shape = RoundedCornerShape(999.dp)
                ) {
                    Text(
                        text = activeLabel,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSecondaryContainer,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                    )
                }
                if (server.certSha256.isNotBlank()) {
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceVariant,
                        shape = RoundedCornerShape(999.dp)
                    ) {
                        Text(
                            text = "TLS Pinning",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                        )
                    }
                }
            }

            if (server.endpoints.size > 1) {
                Row(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    modifier = Modifier.horizontalScroll(rememberScrollState())
                ) {
                    server.endpoints.forEach { ep ->
                        AssistChip(
                            onClick = { onSwitchEndpoint(ep) },
                            label = {
                                Text(
                                    text = Formatters.classifyEndpointLabel(ep),
                                    style = MaterialTheme.typography.labelSmall
                                )
                            }
                        )
                    }
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End
            ) {
                Button(
                    onClick = onConnect,
                    shape = RoundedCornerShape(12.dp)
                ) {
                    Text("Abrir pastas")
                }
            }
        }
    }
}
