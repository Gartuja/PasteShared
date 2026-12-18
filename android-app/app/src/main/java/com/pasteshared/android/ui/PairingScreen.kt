package com.pasteshared.android.ui

import android.os.Build
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.pasteshared.android.R
import com.pasteshared.android.data.AndroidTailscaleState
import com.pasteshared.android.data.Formatters
import com.pasteshared.android.data.PairingParser
import com.pasteshared.android.data.ServerProfile
import com.pasteshared.android.data.ShortCodeCodec

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PairingScreen(
    state: VaultUiState,
    onBack: () -> Unit,
    onOpenTailscale: () -> Unit,
    onRefreshTailscale: () -> Unit,
    onScanQrClick: ((String) -> Unit) -> Unit,
    onProbeManual: (String) -> Unit,
    onPairShortCode: (code: String, pin: String?, deviceName: String, onDone: (ServerProfile) -> Unit) -> Unit,
    onPair: (endpoints: List<String>, code: String, pin: String, fingerprint: String, deviceName: String, trustSystemCa: Boolean, onDone: (ServerProfile) -> Unit) -> Unit,
    onPairCompleted: (ServerProfile) -> Unit
) {
    // 0 = Código Rápido (Tailscale/Wi-Fi), 1 = Cloudflare (Sem VPN), 2 = QR / URI, 3 = DDNS / Manual
    var modeIndex by remember { mutableIntStateOf(0) }
    var shortCode by remember { mutableStateOf("") }
    var cfSlugOrUrl by remember { mutableStateOf("") }
    var cfAltCode by remember { mutableStateOf("") }
    var uriText by remember { mutableStateOf("") }
    var manualHost by remember { mutableStateOf("") }
    var manualCode by remember { mutableStateOf("") }
    var manualFingerprint by remember { mutableStateOf("") }
    var manualUseSystemCa by remember { mutableStateOf(false) }
    var pin by remember { mutableStateOf("") }
    var showOptionalPin by remember { mutableStateOf(false) }
    var deviceName by remember { mutableStateOf(Build.MODEL ?: "Android") }
    var localParseError by remember { mutableStateOf<String?>(null) }

    val decodedShort = remember(shortCode) { ShortCodeCodec.decode(shortCode) }
    val normalizedCfUrl = remember(cfSlugOrUrl) { Formatters.normalizeCloudflareUrl(cfSlugOrUrl) }
    val parsedPayload = remember(uriText) { PairingParser.parse(uriText) }
    val effectiveFingerprint = when (modeIndex) {
        2 -> parsedPayload?.certSha256.orEmpty()
        3 -> manualFingerprint.ifBlank { state.probedFingerprint.orEmpty() }
        else -> ""
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Conectar ao PC", fontWeight = FontWeight.SemiBold) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(painterResource(R.drawable.ic_back), contentDescription = "Voltar")
                    }
                }
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(16.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            if (modeIndex == 0) {
                TailscaleBannerCard(
                    tailscale = state.tailscaleState,
                    onAction = onOpenTailscale,
                    onRefresh = onRefreshTailscale
                )
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                listOf(
                    0 to "Código (Tailscale/Wi-Fi)",
                    1 to "Cloudflare (Sem VPN)",
                    2 to "QR Code / URI",
                    3 to "DDNS / Manual"
                ).forEach { (idx, label) ->
                    FilterChip(
                        selected = modeIndex == idx,
                        onClick = {
                            modeIndex = idx
                            localParseError = null
                        },
                        label = { Text(label) }
                    )
                }
            }

            when (modeIndex) {
                0 -> {
                    Text(
                        "Abra o pasteshared.exe no PC e digite o código exibido na tela (ex: T-XXXX-XXXX-XXXX):",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    OutlinedTextField(
                        value = shortCode,
                        onValueChange = {
                            shortCode = it.uppercase()
                            localParseError = null
                        },
                        label = { Text("Código de conexão do PC") },
                        placeholder = { Text("T-XXXX-XXXX-XXXX") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )

                    decodedShort?.let { dec ->
                        Card(
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer),
                            shape = RoundedCornerShape(14.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.padding(12.dp)) {
                                Text(
                                    text = if (dec.isTailscale) {
                                        "Código Tailscale válido (qualquer internet)"
                                    } else {
                                        "Código Wi-Fi Local válido"
                                    },
                                    fontWeight = FontWeight.SemiBold,
                                    color = MaterialTheme.colorScheme.onPrimaryContainer
                                )
                                Text(
                                    text = "Destino direto: ${dec.ip}:${dec.port}",
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace,
                                    color = MaterialTheme.colorScheme.onPrimaryContainer
                                )
                            }
                        }
                    }

                    OutlinedButton(
                        onClick = {
                            onScanQrClick { scanned ->
                                if (ShortCodeCodec.decode(scanned) != null) {
                                    shortCode = scanned.uppercase()
                                    localParseError = null
                                } else if (PairingParser.parse(scanned) != null) {
                                    uriText = scanned
                                    modeIndex = 2
                                    localParseError = null
                                } else {
                                    localParseError = "QR Code não reconhecido."
                                }
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(painterResource(R.drawable.ic_qr), contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                        Text("Ou escanear QR Code")
                    }

                    if (!state.pairingRequiresPinPrompt && !showOptionalPin) {
                        TextButton(onClick = { showOptionalPin = true }) {
                            Text("O PC tem PIN extra? Toque para informar")
                        }
                    }
                }

                1 -> {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer),
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Text(
                                "Túnel Cloudflare — Sem VPN no celular",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.onSecondaryContainer
                            )
                            Text(
                                "No painel do PC, clique na aba 'Cloudflare' -> 'Iniciar Túnel Sem VPN' e informe os dados abaixo:",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSecondaryContainer
                            )
                        }
                    }

                    OutlinedTextField(
                        value = cfSlugOrUrl,
                        onValueChange = {
                            cfSlugOrUrl = it
                            localParseError = null
                        },
                        label = { Text("Slug ou URL Cloudflare") },
                        placeholder = { Text("ex: happy-blue-cloud-run") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )

                    normalizedCfUrl?.let { url ->
                        Text(
                            text = "Destino HTTPS: $url",
                            style = MaterialTheme.typography.labelSmall,
                            fontFamily = FontFamily.Monospace,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }

                    OutlinedTextField(
                        value = cfAltCode,
                        onValueChange = { cfAltCode = it.uppercase() },
                        label = { Text("Código alternativo do PC (ex: ABCD-EFGH-JKLM)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )

                    if (!showOptionalPin) {
                        TextButton(onClick = { showOptionalPin = true }) {
                            Text("O PC tem PIN extra? Toque para informar")
                        }
                    }
                }

                2 -> {
                    OutlinedButton(
                        onClick = {
                            onScanQrClick { scanned ->
                                uriText = scanned
                                localParseError = if (PairingParser.parse(scanned) == null) {
                                    "QR Code lido não é um link PasteShared válido."
                                } else {
                                    null
                                }
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(painterResource(R.drawable.ic_qr), contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                        Text("Escanear QR Code do PC")
                    }

                    OutlinedTextField(
                        value = uriText,
                        onValueChange = {
                            uriText = it
                            localParseError = null
                        },
                        label = { Text("Ou cole a URI pasteshared://pair?d=...") },
                        maxLines = 3,
                        modifier = Modifier.fillMaxWidth()
                    )

                    parsedPayload?.let { p ->
                        Card(
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer),
                            shape = RoundedCornerShape(14.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(
                                modifier = Modifier.padding(12.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                Text(
                                    "PC detectado: ${p.serverName}",
                                    fontWeight = FontWeight.SemiBold,
                                    color = MaterialTheme.colorScheme.onPrimaryContainer
                                )
                                Text(
                                    "Rotas: ${p.endpoints.joinToString(" • ") { Formatters.classifyEndpointLabel(it) }}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onPrimaryContainer
                                )
                                Text(
                                    "Fingerprint TLS: ${p.certSha256.take(29)}...",
                                    style = MaterialTheme.typography.labelSmall,
                                    fontFamily = FontFamily.Monospace,
                                    color = MaterialTheme.colorScheme.onPrimaryContainer
                                )
                            }
                        }
                    }
                }

                else -> {
                    OutlinedTextField(
                        value = manualHost,
                        onValueChange = { manualHost = it },
                        label = { Text("Endereço do PC (ex: meu-pc.duckdns.org:8443 ou IP)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )

                    OutlinedTextField(
                        value = manualCode,
                        onValueChange = { manualCode = it.uppercase() },
                        label = { Text("Código alternativo (ex: ABCD-EFGH-JKLM)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Usar certificado público (Let's Encrypt)", style = MaterialTheme.typography.bodyMedium)
                            Text(
                                "Ative apenas se seu domínio DDNS usa proxy/certificado público válido.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Switch(
                            checked = manualUseSystemCa,
                            onCheckedChange = { manualUseSystemCa = it }
                        )
                    }

                    if (!manualUseSystemCa) {
                        OutlinedTextField(
                            value = manualFingerprint,
                            onValueChange = { manualFingerprint = it },
                            label = { Text("Fingerprint SHA-256 (opcional se consultar abaixo)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )

                        OutlinedButton(
                            onClick = { onProbeManual(manualHost) },
                            enabled = !state.isPairing && manualHost.isNotBlank(),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("Consultar certificado TLS do servidor")
                        }

                        state.probedFingerprint?.let { fp ->
                            Card(
                                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
                                shape = RoundedCornerShape(14.dp),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(modifier = Modifier.padding(12.dp)) {
                                    Text(
                                        "Confirme se este SHA-256 bate com o certificado do servidor:",
                                        style = MaterialTheme.typography.bodySmall,
                                        fontWeight = FontWeight.SemiBold
                                    )
                                    Spacer(Modifier.height(4.dp))
                                    Text(
                                        text = fp,
                                        style = MaterialTheme.typography.labelSmall,
                                        fontFamily = FontFamily.Monospace
                                    )
                                }
                            }
                        }
                    }
                }
            }

            if (modeIndex >= 2 || state.pairingRequiresPinPrompt || showOptionalPin) {
                OutlinedTextField(
                    value = pin,
                    onValueChange = { pin = it },
                    label = {
                        Text(
                            if (state.pairingRequiresPinPrompt) {
                                "PIN extra do computador (obrigatório neste PC)"
                            } else {
                                "PIN do computador (deixe vazio se não definiu)"
                            }
                        )
                    },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            }

            OutlinedTextField(
                value = deviceName,
                onValueChange = { deviceName = it },
                label = { Text("Nome deste celular no PC") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )

            (localParseError ?: state.errorBanner)?.let { err ->
                Text(
                    text = err,
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall
                )
            }

            Button(
                onClick = {
                    when (modeIndex) {
                        0 -> {
                            if (decodedShort == null) {
                                localParseError = "Código inválido. Confira os caracteres (ex: T-XXXX-XXXX-XXXX)."
                                return@Button
                            }
                            onPairShortCode(shortCode, pin.ifBlank { null }, deviceName, onPairCompleted)
                        }
                        1 -> {
                            val cfUrl = normalizedCfUrl
                            if (cfUrl == null) {
                                localParseError = "Informe o slug ou URL .trycloudflare.com válida."
                                return@Button
                            }
                            if (cfAltCode.isBlank()) {
                                localParseError = "Informe o código alternativo exibido na aba Cloudflare do PC."
                                return@Button
                            }
                            onPair(listOf(cfUrl), cfAltCode, pin, "", deviceName, true, onPairCompleted)
                        }
                        2 -> {
                            val p = parsedPayload
                            if (p == null) {
                                localParseError = "Escaneie o QR Code ou cole uma URI pasteshared://pair válida."
                                return@Button
                            }
                            if (p.endpoints.isEmpty()) {
                                localParseError = "A URI não contém endereços de rede. Use o modo Manual."
                                return@Button
                            }
                            onPair(p.endpoints, p.pairingCode, pin, p.certSha256, deviceName, false, onPairCompleted)
                        }
                        else -> {
                            val normUrl = Formatters.normalizeHttpsUrl(manualHost)
                            if (normUrl == null) {
                                localParseError = "Endereço do PC inválido."
                                return@Button
                            }
                            if (!manualUseSystemCa && effectiveFingerprint.isBlank()) {
                                localParseError = "Consulte ou informe o fingerprint SHA-256 antes de parear."
                                return@Button
                            }
                            onPair(
                                listOf(normUrl),
                                manualCode,
                                pin,
                                if (manualUseSystemCa) "" else effectiveFingerprint,
                                deviceName,
                                manualUseSystemCa,
                                onPairCompleted
                            )
                        }
                    }
                },
                enabled = !state.isPairing,
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .height(50.dp)
            ) {
                if (state.isPairing) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(20.dp),
                        strokeWidth = 2.dp,
                        color = MaterialTheme.colorScheme.onPrimary
                    )
                    Spacer(Modifier.width(10.dp))
                    Text("Conectando e protegendo...")
                } else {
                    Text("Conectar e Parear")
                }
            }
        }
    }
}

@Composable
fun TailscaleBannerCard(
    tailscale: AndroidTailscaleState,
    onAction: () -> Unit,
    onRefresh: () -> Unit
) {
    val containerColor = when {
        tailscale.vpnActive -> MaterialTheme.colorScheme.primaryContainer
        tailscale.appInstalled -> MaterialTheme.colorScheme.secondaryContainer
        else -> MaterialTheme.colorScheme.surfaceVariant
    }
    val title = when {
        tailscale.vpnActive -> "Tailscale VPN ativo"
        tailscale.appInstalled -> "Tailscale instalado (VPN desligada)"
        else -> "Tailscale não encontrado"
    }
    val subtitle = when {
        tailscale.vpnActive -> "Conexão direta criptografada pronta para qualquer internet."
        tailscale.appInstalled -> "Ligue o Tailscale para usar códigos T-... fora de casa, ou use Túnel Cloudflare."
        else -> "Instale o Tailscale para códigos T-..., ou conecte via Túnel Cloudflare sem VPN."
    }
    val actionLabel = when {
        tailscale.vpnActive -> "Atualizar"
        tailscale.appInstalled -> "Abrir Tailscale"
        else -> "Instalar"
    }

    Card(
        colors = CardDefaults.cardColors(containerColor = containerColor),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier.padding(12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(title, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                Text(subtitle, style = MaterialTheme.typography.bodySmall)
            }
            Spacer(Modifier.width(8.dp))
            TextButton(onClick = if (tailscale.vpnActive) onRefresh else onAction) {
                Text(actionLabel)
            }
        }
    }
}
