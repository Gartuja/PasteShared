# PasteShared — Acesso Remoto Seguro e Leve às Pastas do PC

O **PasteShared** permite acessar pastas, documentos, vídeos, áudios e arquivos do seu computador diretamente pelo celular Android de qualquer lugar (inclusive fora da rede local), **sem espelhamento de tela**, com interface nativa leve e foco em **segurança ponta a ponta**.

O projeto neste repositório possui dois módulos:
1. **`pc-agent/`** — Aplicativo nativo para **Windows e Linux** em **Rust** (`pasteshared.exe` / `pasteshared`), com janela própria e ícone na bandeja do sistema (*System Tray*) — **sem abrir terminal preto nem depender do navegador externo**.
2. **`android-app/`** — Aplicativo **Android nativo em Kotlin** (Jetpack Compose + Media3 + OkHttp + Android Keystore + Biometria), com reprodutor de vídeo/áudio e leitor de documentos integrados.

---

## Principais Recursos

### No Computador (`pasteshared.exe` / `pasteshared`)
- **Aplicativo nativo independente:** abre janela própria via WebView nativa do sistema (`WebView2` no Windows / `WebKitGTK` no Linux) e minimiza para a bandeja do sistema, sem abrir janela de console e sem abrir abas do navegador.
- **Conexões seguras multi-modo:**
  1. **Tailscale (Recomendado):** pareamento em segundos com código curto `T-XXXX-XXXX-XXXX` e prova criptográfica HMAC-SHA256, funcionando em qualquer Wi-Fi, 4G ou 5G sem abrir portas no roteador.
  2. **Túnel Cloudflare (`cloudflared` — Sem VPN no celular):** inicia um túnel HTTPS temporário em 1 clique diretamente pelo painel.
  3. **Wi-Fi Local (LAN):** conexão direta na rede local via código curto `W-...` / `X-...` na velocidade máxima do roteador.
  4. **IP / DDNS Direto:** compatível com domínio próprio, Certificate Pinning ou certificado Let's Encrypt.
- **Controle remoto de energia (opcional):** interruptor nas configurações do PC para permitir ou bloquear que o celular envie comandos de **Suspender**, **Hibernar** ou **Desligar** o computador (desativado por padrão).
- **Atualização automática pelo GitHub Releases:** botão **Buscar Atualizações** no painel que consulta a release mais recente de `Gartuja/DockShared`, baixa o binário atualizado, valida o cabeçalho executável e reinicia o aplicativo automaticamente.
- **Isolamento rígido de pastas (Path Jail):** apenas pastas explicitamente adicionadas por você ficam acessíveis; travessias `..`, nomes reservados e symlinks fora da raiz são bloqueados. Upload, criação de pastas, renomeação e exclusão começam desativados por padrão.

### No Celular Android (`PasteShared`)
- **Player e leitor integrados no próprio app:**
  - **Vídeos** (`.mp4`, `.mkv`, `.mov`, `.webm`, etc.) e **Áudios** (`.mp3`, `.wav`, `.flac`, `.ogg`, `.m4a`) reproduzidos diretamente por streaming HTTPS/TLS com suporte a HTTP `Range` (avançar/retroceder sem baixar tudo antes), usando Jetpack Media3 (`ExoPlayer`).
  - **Documentos PDF** renderizados página a página dentro do app via `PdfRenderer`.
  - **Imagens** com zoom/pan e **textos/códigos** visualizados instantaneamente.
- **Controle remoto de energia do PC:** quando habilitado no computador, exibe botões de **Suspender**, **Hibernar** e **Desligar** com confirmação dupla no topo da tela de arquivos.
- **Atualizador integrado:** botão no painel principal para buscar novas versões diretamente das **Releases do GitHub**, baixar o APK oficial e iniciar a instalação no aparelho.
- **Segurança Android:**
  - TLS obrigatório (`cleartextTrafficPermitted="false"`) com **Certificate Pinning SHA-256**.
  - Tokens e chaves protegidos no **Android Keystore (AES-256-GCM)**.
  - Bloqueio opcional por **biometria** e proteção de tela (`FLAG_SECURE`).

---

## Downloads Prontos (Executável e APK)

Os binários pré-compilados estão disponíveis diretamente neste repositório e nas [Releases do GitHub](https://github.com/Gartuja/DockShared/releases):

- **Windows (PC):** [`pc-agent/dist/pasteshared.exe`](pc-agent/dist/pasteshared.exe)
- **Android (APK Otimizado / Release):** [`android-app/dist/PasteShared-release.apk`](android-app/dist/PasteShared-release.apk)
- **Android (APK Debug):** [`android-app/dist/PasteShared-debug.apk`](android-app/dist/PasteShared-debug.apk)

---

## Como Usar (Passo a Passo Rápido)

1. **No PC (Windows):**
   - Execute [`pc-agent/dist/pasteshared.exe`](pc-agent/dist/pasteshared.exe).
   - Adicione as pastas que deseja compartilhar com o celular e ajuste as permissões desejadas (como upload ou controle de energia).
   - Copie o código exibido no painel (ex: `T-XXXX-XXXX-XXXX`) ou use o QR Code / aba Cloudflare / Wi-Fi Local.
2. **No Android:**
   - Instale [`android-app/dist/PasteShared-release.apk`](android-app/dist/PasteShared-release.apk).
   - Toque em **Adicionar PC**, digite o código do computador e toque em **Conectar e Parear**.
   - Navegue pelas pastas, assista vídeos, ouça músicas, leia PDFs, envie arquivos ou baixe pastas compactadas em `.zip`.

---

## Compilação a partir do Código-Fonte

### Computador (`pc-agent/` — Windows e Linux)
Requer **Rust/Cargo** (no Linux, também requer bibliotecas WebKitGTK/GTK3 para a janela nativa).

- **Windows:**
  ```powershell
  .\pc-agent\scripts\build-windows.ps1
  ```
- **Linux:**
  ```bash
  chmod +x pc-agent/scripts/build-linux.sh pc-agent/scripts/install-linux.sh
  ./pc-agent/scripts/build-linux.sh
  ./pc-agent/scripts/install-linux.sh
  ```
- *(Modo CLI/servidor headless continua disponível via `--cli` ou subcomandos: `init`, `start`, `pair`, `roots`, `devices`, `config`, `service`, `status`.)*

### Android (`android-app/`)
Requer **JDK 17+** e **Android SDK 35** (ou **Android Studio**):
```powershell
cd android-app
.\gradlew.bat testDebugUnitTest assembleDebug assembleRelease
```

---

## Arquitetura de Segurança Resumida

- **TLS ECDSA P-256 + Pinning:** tráfego exclusivamente HTTPS com verificação SHA-256 do certificado do computador.
- **Pareamento autenticado:** desafio HMAC-SHA256 com código de uso único + PIN opcional com hash **Argon2id**.
- **Tokens revogáveis:** cada celular recebe um token único; um dispositivo perdido pode ser revogado em 1 clique no PC sem afetar outros celulares.
- **Limite de tentativas:** bloqueio automático progressivo após falhas consecutivas de autenticação.
