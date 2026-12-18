# PasteShared — Acesso Remoto Seguro e Leve às Pastas do PC

O **PasteShared (`v0.3.0`)** permite acessar pastas, documentos, vídeos, áudios e arquivos do seu computador pelo celular Android de qualquer lugar (inclusive fora da rede local), **sem espelhamento de tela**, com janela nativa no computador e foco em **segurança criptográfica moderna**.

---

## Downloads (Instaladores e Versões Compactadas)

Baixe sempre a última versão diretamente na aba [**Releases do GitHub**](https://github.com/Gartuja/PasteShared/releases/latest):

| Plataforma | Instalador | Versão Compactada | Observações |
| :--- | :--- | :--- | :--- |
| **Windows (64-bit)** | [`PasteShared-Setup-v0.3.0.exe`](https://github.com/Gartuja/PasteShared/releases/latest/download/PasteShared-Setup-v0.3.0.exe) | [`PasteShared-Windows-Portable-v0.3.0.zip`](https://github.com/Gartuja/PasteShared/releases/latest/download/PasteShared-Windows-Portable-v0.3.0.zip) | Já inclui `pasteshared.exe` e **`WebView2Loader.dll`**. Sem janela preta e sem abrir navegador externo. |
| **Android** | [`PasteShared-release.apk`](https://github.com/Gartuja/PasteShared/releases/latest/download/PasteShared-release.apk) | [`PasteShared-Android-v0.3.0.zip`](https://github.com/Gartuja/PasteShared/releases/latest/download/PasteShared-Android-v0.3.0.zip) | APK otimizado e assinado, com player de vídeo/áudio/PDF integrado e janela flutuante. |
| **Linux (x86_64)** | — | [`PasteShared-Linux-v0.3.0.tar.gz`](https://github.com/Gartuja/PasteShared/releases/latest/download/PasteShared-Linux-v0.3.0.tar.gz) | Contém código-fonte e o instalador automático `./scripts/install-linux.sh` (desktop, bandeja e autostart). |

---

## Segurança Reforçada (`v0.3.0`)

Para impedir interceptação, downgrade criptográfico e sequestro/reprodução de sessões durante transferências e leituras de arquivos:

- **TLS 1.3 Estrito (Zero TLS 1.2 e Zero AES-128 / P-256):**
  - Somente protocolo **TLS 1.3** habilitado no servidor e no aplicativo Android.
  - Apenas suítes AEAD de **256 bits**: `TLS_AES_256_GCM_SHA384` e `TLS_CHACHA20_POLY1305_SHA256`.
  - Troca de chaves **X25519** / **P-384** e certificado **ECDSA P-384 (`secp384r1` / SHA-384)** com **Certificate Pinning SHA-256** no Android.
- **Pareamento com Acordo de Chaves X25519 + HKDF-SHA256:**
  - Durante o pareamento, PC e celular negociam uma chave de assinatura HMAC de 256 bits via **ECDH X25519 efêmero** — essa chave nunca trafega pela rede.
  - Protegido por código de uso único (com prova HMAC mútua no modo Tailscale/Wi-Fi) + PIN opcional com hash **Argon2id**.
- **Assinatura Anti-Replay em Todas as Requisições e Streams:**
  - Toda listagem, download, streaming de vídeo/áudio (`Range`), upload e comando de energia exige cabeçalhos únicos assinados (`X-PasteShared-Ts`, `X-PasteShared-Nonce`, `X-PasteShared-Sig`) validados com janela temporal e bloqueio de replay no servidor.
- **Path Jail Estrito:**
  - Apenas pastas autorizadas ficam visíveis; travessias (`..`), symlinks externos e nomes reservados são bloqueados. Upload, criação de pastas, renomeação, exclusão e comandos de energia começam **desativados** por padrão.

---

## Recursos Principais

### No Computador (Windows e Linux)
- **Janela nativa independente + Bandeja do sistema:** sem janela de terminal preto e sem depender de abas do navegador externo.
- **Ligar junto com o sistema:** opção integrada no painel para iniciar minimizado na bandeja junto com o Windows ou Linux (`--minimized`).
- **4 modos de conexão segura:** **Tailscale** (recomendado, código `T-XXXX-XXXX-XXXX` em qualquer internet), **Túnel Cloudflare** (sem VPN no celular), **Wi-Fi Local** e **IP / DDNS Direto**.
- **Comandos de energia pelo celular (opcional):** habilite no painel do PC para **Suspender**, **Hibernar** ou **Desligar** remotamente.
- **Auto-atualizador:** botão **Buscar Atualizações** no painel que baixa a nova release do GitHub (atualizando inclusive `WebView2Loader.dll`).

### No Celular Android (`PasteShared`)
- **Janela flutuante ativa:** exibe o estado em tempo real (**ativo no Android**, **recebendo arquivo**, **passando arquivo** ou **transmitindo mídia** com progresso em %) dentro do app e opcionalmente sobreposto a outros aplicativos.
- **Mídia e documentos dentro do app:** reprodutor de vídeo e áudio em streaming (Media3 ExoPlayer), leitor de PDF nativo (`PdfRenderer`), visualizador de imagens com zoom e leitor de texto/código.
- **Auto-atualizador integrado:** busca novas releases no GitHub, baixa o APK oficial e inicia a atualização diretamente pelo app.
- **Biometria e `FLAG_SECURE`:** armazenamento cifrado no **Android Keystore (AES-256-GCM)** com proteção opcional contra capturas de tela.

---

## Instalação no Linux

Extraia o pacote Linux e execute o instalador incluído:
```bash
tar -xzf PasteShared-Linux-v0.3.0.tar.gz
cd PasteShared-Linux
chmod +x scripts/build-linux.sh scripts/install-linux.sh
./scripts/install-linux.sh
```
O script instala as dependências de interface (`GTK3` / `WebKitGTK` / `AppIndicator` quando necessário), compila o binário nativo em `~/.local/bin/pasteshared`, cria o atalho e o ícone no menu de aplicativos e oferece a opção de ligar junto com o sistema.
