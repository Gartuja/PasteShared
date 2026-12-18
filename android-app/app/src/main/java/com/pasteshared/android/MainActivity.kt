package com.pasteshared.android

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.fragment.app.FragmentActivity
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.codescanner.GmsBarcodeScannerOptions
import com.google.mlkit.vision.codescanner.GmsBarcodeScanning
import com.pasteshared.android.data.TailscaleHelper
import com.pasteshared.android.ui.BrowserScreen
import com.pasteshared.android.ui.PairingScreen
import com.pasteshared.android.ui.PasteSharedTheme
import com.pasteshared.android.ui.PreviewDialog
import com.pasteshared.android.ui.ServersScreen
import com.pasteshared.android.ui.VaultViewModel
import java.io.File

class MainActivity : FragmentActivity() {

    private val viewModel: VaultViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        setContent {
            val state by viewModel.state.collectAsState()
            var showPairingScreen by remember { mutableStateOf(false) }
            var pendingUpdateApk by remember { mutableStateOf<File?>(null) }

            LaunchedEffect(state.screenShieldEnabled) {
                if (state.screenShieldEnabled) {
                    window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                } else {
                    window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                }
            }

            LaunchedEffect(state.isLocked) {
                if (state.isLocked) {
                    triggerBiometricPrompt { viewModel.unlock() }
                }
            }

            val uploadPickerLauncher = rememberLauncherForActivityResult(
                contract = ActivityResultContracts.OpenMultipleDocuments()
            ) { uris ->
                if (uris.isNotEmpty()) {
                    viewModel.uploadUris(uris)
                }
            }

            val unknownSourcesLauncher = rememberLauncherForActivityResult(
                contract = ActivityResultContracts.StartActivityForResult()
            ) {
                val pending = pendingUpdateApk
                pendingUpdateApk = null
                if (pending != null && pending.exists()) {
                    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O || packageManager.canRequestPackageInstalls()) {
                        launchApkInstallerIntent(pending)
                    } else {
                        Toast.makeText(
                            this@MainActivity,
                            "Permissão de instalação não concedida. Tente atualizar novamente.",
                            Toast.LENGTH_LONG
                        ).show()
                    }
                }
            }

            PasteSharedTheme {
                Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                    if (state.isLocked) {
                        LockedGateScreen(onRetryUnlock = {
                            triggerBiometricPrompt { viewModel.unlock() }
                        })
                    } else if (showPairingScreen) {
                        BackHandler {
                            viewModel.clearProbedFingerprint()
                            showPairingScreen = false
                        }
                        PairingScreen(
                            state = state,
                            onBack = {
                                viewModel.clearProbedFingerprint()
                                showPairingScreen = false
                            },
                            onOpenTailscale = { TailscaleHelper.openOrInstallTailscale(this) },
                            onRefreshTailscale = { viewModel.refreshTailscaleState() },
                            onScanQrClick = { onScanned ->
                                startQrScanner(onScanned)
                            },
                            onProbeManual = { url -> viewModel.probeManualEndpoint(url) },
                            onPairShortCode = { code, pin, devName, onDone ->
                                viewModel.pairWithShortCode(code, pin, devName, onDone)
                            },
                            onPair = { eps, code, pin, fp, devName, trustCa, onDone ->
                                viewModel.pairServer(eps, code, pin, fp, devName, trustCa, onDone)
                            },
                            onPairCompleted = { pairedProfile ->
                                showPairingScreen = false
                                viewModel.connectToServer(pairedProfile)
                            }
                        )
                    } else if (state.activeServer != null) {
                        BackHandler {
                            if (!viewModel.navigateUp()) {
                                viewModel.disconnectServer()
                            }
                        }
                        BrowserScreen(
                            state = state,
                            onDisconnect = { viewModel.disconnectServer() },
                            onRefresh = { viewModel.refresh() },
                            onSelectRoot = { root -> viewModel.selectRoot(root) },
                            onOpenFolder = { entry -> viewModel.openFolder(entry) },
                            onNavigateBreadcrumb = { rel -> viewModel.navigateBreadcrumb(rel) },
                            onSearch = { q -> viewModel.runSearch(q) },
                            onClearSearch = { viewModel.clearSearch() },
                            onSetSortMode = { mode -> viewModel.setSortMode(mode) },
                            onDownloadEntry = { entry, asZip -> viewModel.downloadEntry(entry, asZip) },
                            onPreviewOrOpen = { entry ->
                                viewModel.previewOrOpenEntry(entry) { file, mime ->
                                    openExternalFile(file, mime)
                                }
                            },
                            onPickUploadFiles = { uploadPickerLauncher.launch(arrayOf("*/*")) },
                            onCreateFolder = { name -> viewModel.createFolder(name) },
                            onPowerCommand = { action -> viewModel.sendPowerCommand(action) },
                            onCancelTransfer = { viewModel.cancelTransfer() },
                            onDismissMessages = { viewModel.clearMessages() }
                        )
                    } else {
                        ServersScreen(
                            state = state,
                            onAddServer = {
                                viewModel.clearMessages()
                                viewModel.refreshTailscaleState()
                                showPairingScreen = true
                            },
                            onOpenTailscale = { TailscaleHelper.openOrInstallTailscale(this) },
                            onRefreshTailscale = { viewModel.refreshTailscaleState() },
                            onCheckUpdates = { viewModel.checkForUpdates() },
                            onDownloadUpdate = {
                                viewModel.downloadAndInstallUpdate { apkFile ->
                                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !packageManager.canRequestPackageInstalls()) {
                                        pendingUpdateApk = apkFile
                                        Toast.makeText(
                                            this@MainActivity,
                                            "Ative 'Permitir desta fonte' para concluir a instalação da atualização.",
                                            Toast.LENGTH_LONG
                                        ).show()
                                        unknownSourcesLauncher.launch(
                                            Intent(
                                                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                                                Uri.parse("package:$packageName")
                                            )
                                        )
                                    } else {
                                        launchApkInstallerIntent(apkFile)
                                    }
                                }
                            },
                            onDismissUpdate = { viewModel.dismissUpdateDialog() },
                            onConnect = { server -> viewModel.connectToServer(server) },
                            onSwitchEndpoint = { server, ep -> viewModel.switchEndpoint(server, ep) },
                            onRemoveServer = { server -> viewModel.removeServer(server) },
                            onToggleBiometric = { enabled ->
                                if (enabled && !canAuthenticateBiometric()) {
                                    Toast.makeText(
                                        this,
                                        "Biometria ou bloqueio de tela não configurado neste aparelho.",
                                        Toast.LENGTH_LONG
                                    ).show()
                                } else {
                                    viewModel.setBiometricEnabled(enabled)
                                }
                            },
                            onToggleScreenShield = { enabled -> viewModel.setScreenShieldEnabled(enabled) },
                            onDismissMessages = { viewModel.clearMessages() }
                        )
                    }

                    state.preview?.let { previewContent ->
                        PreviewDialog(
                            content = previewContent,
                            onDismiss = { viewModel.closePreview() }
                        )
                    }
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        viewModel.refreshTailscaleState()
    }

    private fun canAuthenticateBiometric(): Boolean {
        val mgr = BiometricManager.from(this)
        val authenticators = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL
        } else {
            BiometricManager.Authenticators.BIOMETRIC_WEAK
        }
        return mgr.canAuthenticate(authenticators) == BiometricManager.BIOMETRIC_SUCCESS
    }

    private fun triggerBiometricPrompt(onUnlocked: () -> Unit) {
        if (!canAuthenticateBiometric()) {
            onUnlocked()
            return
        }
        val executor = ContextCompat.getMainExecutor(this)
        val prompt = BiometricPrompt(
            this,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    super.onAuthenticationSucceeded(result)
                    onUnlocked()
                }
            }
        )
        val infoBuilder = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Desbloquear PasteShared")
            .setSubtitle("Confirme sua identidade para acessar seus computadores")

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            infoBuilder.setAllowedAuthenticators(
                BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL
            )
        } else {
            infoBuilder.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_WEAK)
            infoBuilder.setNegativeButtonText("Cancelar")
        }

        prompt.authenticate(infoBuilder.build())
    }

    private fun startQrScanner(onScanned: (String) -> Unit) {
        try {
            val options = GmsBarcodeScannerOptions.Builder()
                .setBarcodeFormats(Barcode.FORMAT_QR_CODE)
                .build()
            val scanner = GmsBarcodeScanning.getClient(this, options)
            scanner.startScan()
                .addOnSuccessListener { barcode ->
                    val raw = barcode.rawValue
                    if (!raw.isNullOrBlank()) {
                        onScanned(raw)
                    }
                }
                .addOnFailureListener { e ->
                    Toast.makeText(
                        this,
                        "Scanner indisponível (${e.localizedMessage}). Cole a URI manualmente.",
                        Toast.LENGTH_LONG
                    ).show()
                }
        } catch (_: Exception) {
            Toast.makeText(
                this,
                "Google Play Services ausente. Cole a URI pasteshared://pair manualmente.",
                Toast.LENGTH_LONG
            ).show()
        }
    }

    private fun openExternalFile(file: File, mimeType: String) {
        try {
            val uri = FileProvider.getUriForFile(this, "${packageName}.fileprovider", file)
            val intent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(uri, mimeType)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            startActivity(Intent.createChooser(intent, "Abrir com"))
        } catch (_: Exception) {
            Toast.makeText(
                this,
                "Nenhum aplicativo encontrado para abrir este tipo de arquivo. Use Baixar.",
                Toast.LENGTH_LONG
            ).show()
        }
    }

    private fun launchApkInstallerIntent(file: File) {
        try {
            val uri = FileProvider.getUriForFile(this, "${packageName}.fileprovider", file)
            val intent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(uri, "application/vnd.android.package-archive")
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            startActivity(intent)
        } catch (e: Exception) {
            Toast.makeText(
                this,
                "Não foi possível abrir o instalador do APK (${e.localizedMessage}).",
                Toast.LENGTH_LONG
            ).show()
        }
    }
}

@Composable
private fun LockedGateScreen(onRetryUnlock: () -> Unit) {
    Box(
        modifier = Modifier
            .fillMaxSize()
            .padding(24.dp),
        contentAlignment = Alignment.Center
    ) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Icon(
                painter = painterResource(R.drawable.ic_lock),
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(48.dp)
            )
            Text("PasteShared bloqueado", style = MaterialTheme.typography.titleLarge)
            Spacer(Modifier.height(4.dp))
            Button(onClick = onRetryUnlock) {
                Text("Desbloquear")
            }
        }
    }
}
