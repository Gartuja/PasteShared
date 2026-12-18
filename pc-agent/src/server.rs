use anyhow::{Context, Result};
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Multipart, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use futures_util::StreamExt;
use http_range::HttpRange;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as HttpServerBuilder;
use hyper_util::service::TowerToHyperService;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs;
use std::io::SeekFrom;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::SystemTime;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_util::io::ReaderStream;
use tracing::{error, info, warn};
use uuid::Uuid;
use walkdir::WalkDir;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

use crate::config::{config_file_path, AppConfig, PairedDevice, SharedRoot};
use crate::fs_jail::{
    canonicalize_clean, list_directory, resolve_existing_path, resolve_new_child_path,
    sanitize_filename_only, search_in_root, split_parent_rel, validate_segment, FileEntry,
    JailError, JailErrorKind,
};
use crate::net::discover_endpoints_with_tunnel;
use crate::security::{
    constant_time_eq_str, generate_device_token, hash_token, hmac_sha256, verify_pin,
    PairingManager, RateLimiter,
};
use crate::tunnel::CloudflareTunnelManager;

#[derive(Clone, Copy, Debug)]
pub struct ClientAddr(pub IpAddr);

#[derive(Debug, Clone, Serialize)]
pub struct AuditLogEntry {
    pub timestamp: String,
    pub level: String,
    pub message: String,
}

#[derive(Clone)]
pub struct ServerState {
    pub config_dir: PathBuf,
    pub config: Arc<RwLock<AppConfig>>,
    pub config_mtime: Arc<RwLock<Option<SystemTime>>>,
    pub pairing: Arc<PairingManager>,
    pub rate_limiter: Arc<RateLimiter>,
    pub cert_sha256_bytes: [u8; 32],
    pub cloudflare: CloudflareTunnelManager,
    pub audit_log: Arc<RwLock<VecDeque<AuditLogEntry>>>,
}

impl ServerState {
    pub fn new(
        config_dir: PathBuf,
        config: AppConfig,
        pairing: Arc<PairingManager>,
        cert_sha256_bytes: [u8; 32],
    ) -> Self {
        Self::with_tunnel(
            config_dir,
            config,
            pairing,
            cert_sha256_bytes,
            CloudflareTunnelManager::new(),
        )
    }

    pub fn with_tunnel(
        config_dir: PathBuf,
        config: AppConfig,
        pairing: Arc<PairingManager>,
        cert_sha256_bytes: [u8; 32],
        cloudflare: CloudflareTunnelManager,
    ) -> Self {
        let mtime = fs::metadata(config_file_path(&config_dir))
            .and_then(|m| m.modified())
            .ok();
        Self {
            config_dir,
            config: Arc::new(RwLock::new(config)),
            config_mtime: Arc::new(RwLock::new(mtime)),
            pairing,
            rate_limiter: Arc::new(RateLimiter::default()),
            cert_sha256_bytes,
            cloudflare,
            audit_log: Arc::new(RwLock::new(VecDeque::with_capacity(120))),
        }
    }

    pub fn push_audit(&self, level: &str, message: impl Into<String>) {
        let msg = message.into();
        let entry = AuditLogEntry {
            timestamp: Utc::now().format("%H:%M:%S").to_string(),
            level: level.to_string(),
            message: msg,
        };
        let mut guard = self.audit_log.write().expect("audit log lock poisoned");
        if guard.len() >= 100 {
            guard.pop_back();
        }
        guard.push_front(entry);
    }

    pub fn reload_if_changed(&self) {
        let path = config_file_path(&self.config_dir);
        let Ok(meta) = fs::metadata(&path) else { return };
        let Ok(disk_mtime) = meta.modified() else { return };

        let changed = {
            let last = self.config_mtime.read().expect("mtime lock poisoned");
            *last != Some(disk_mtime)
        };
        if !changed {
            return;
        }
        if let Ok(fresh) = AppConfig::load(&self.config_dir) {
            {
                let mut cfg = self.config.write().expect("config lock poisoned");
                *cfg = fresh;
            }
            let mut last = self.config_mtime.write().expect("mtime lock poisoned");
            *last = Some(disk_mtime);
            info!("Configuração recarregada do disco (config.toml atualizado).");
        }
    }

    fn update_mtime_after_save(&self) {
        let path = config_file_path(&self.config_dir);
        if let Ok(mtime) = fs::metadata(path).and_then(|m| m.modified()) {
            let mut last = self.config_mtime.write().expect("mtime lock poisoned");
            *last = Some(mtime);
        }
    }
}

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

enum ApiError {
    Status(StatusCode, String),
    RateLimited(u64),
    Jail(JailError),
}

impl From<JailError> for ApiError {
    fn from(err: JailError) -> Self {
        Self::Jail(err)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self {
            ApiError::Status(code, msg) => (code, Json(ErrorBody { error: msg })).into_response(),
            ApiError::RateLimited(retry_after) => {
                let mut resp = (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(ErrorBody {
                        error: format!("Muitas tentativas falhas. Tente novamente em {retry_after}s."),
                    }),
                )
                    .into_response();
                if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
                    resp.headers_mut().insert(header::RETRY_AFTER, val);
                }
                resp
            }
            ApiError::Jail(j) => {
                let code = match j.kind {
                    JailErrorKind::NotFound => StatusCode::NOT_FOUND,
                    JailErrorKind::Forbidden => StatusCode::FORBIDDEN,
                    JailErrorKind::BadRequest => StatusCode::BAD_REQUEST,
                    JailErrorKind::Conflict => StatusCode::CONFLICT,
                };
                (code, Json(ErrorBody { error: j.message })).into_response()
            }
        }
    }
}

pub fn build_router(state: ServerState) -> Router {
    Router::new()
        .route("/api/v1/health", get(health_handler))
        .route("/api/v1/pair", post(pair_handler))
        .route("/api/v1/pair-challenge", get(pair_challenge_handler))
        .route("/api/v1/pair-code", post(pair_code_handler))
        .route("/api/v1/unpair", post(unpair_handler))
        .route("/api/v1/info", get(info_handler))
        .route("/api/v1/power", post(power_handler))
        .route("/api/v1/list", get(list_handler))
        .route("/api/v1/search", get(search_handler))
        .route("/api/v1/download", get(download_handler))
        .route("/api/v1/archive", get(archive_handler))
        .route(
            "/api/v1/upload",
            post(upload_handler).layer(DefaultBodyLimit::disable()),
        )
        .route("/api/v1/mkdir", post(mkdir_handler))
        .route("/api/v1/rename", post(rename_handler))
        .route("/api/v1/delete", delete(delete_handler))
        .with_state(state)
}

pub async fn run_https_server(
    state: ServerState,
    tls_config: Arc<rustls::ServerConfig>,
    bind_addr: SocketAddr,
    mut external_shutdown: Option<tokio::sync::watch::Receiver<bool>>,
) -> Result<()> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("Não foi possível abrir a porta TLS em {bind_addr}"))?;
    let acceptor = TlsAcceptor::from(tls_config);
    let router = build_router(state);

    info!("Servidor HTTPS VaultLink ativo em https://{bind_addr}");

    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            info!("Sinal de encerramento recebido. Finalizando VaultLink...");
            let _ = shutdown_tx.send(true);
        }
    });

    loop {
        let ext_fut = async {
            if let Some(rx) = external_shutdown.as_mut() {
                let _ = rx.changed().await;
            } else {
                std::future::pending::<()>().await;
            }
        };

        tokio::select! {
            _ = shutdown_rx.changed() => {
                break;
            }
            _ = ext_fut => {
                break;
            }
            accepted = listener.accept() => {
                let (tcp_stream, peer_addr) = match accepted {
                    Ok(v) => v,
                    Err(e) => {
                        warn!("Erro ao aceitar conexão TCP: {e}");
                        continue;
                    }
                };
                let acceptor = acceptor.clone();
                let app = router.clone().layer(Extension(ClientAddr(peer_addr.ip())));

                tokio::spawn(async move {
                    let tls_stream = match acceptor.accept(tcp_stream).await {
                        Ok(s) => s,
                        Err(e) => {
                            warn!("Handshake TLS falhou de {peer_addr}: {e}");
                            return;
                        }
                    };
                    let io = TokioIo::new(tls_stream);
                    let service = TowerToHyperService::new(app);
                    if let Err(err) = HttpServerBuilder::new(TokioExecutor::new())
                        .serve_connection_with_upgrades(io, service)
                        .await
                    {
                        warn!("Erro na conexão HTTP/TLS com {peer_addr}: {err}");
                    }
                });
            }
        }
    }

    Ok(())
}

fn check_rate_limit(state: &ServerState, ip: IpAddr) -> std::result::Result<(), ApiError> {
    if let Some(wait) = state.rate_limiter.check_blocked(ip) {
        return Err(ApiError::RateLimited(wait.as_secs().max(1)));
    }
    Ok(())
}

fn authenticate_device(
    state: &ServerState,
    headers: &HeaderMap,
    ip: IpAddr,
) -> std::result::Result<PairedDevice, ApiError> {
    check_rate_limit(state, ip)?;
    state.reload_if_changed();

    let auth_val = headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    let token = auth_val
        .strip_prefix("Bearer ")
        .or_else(|| auth_val.strip_prefix("bearer "))
        .map(str::trim)
        .unwrap_or("");

    if token.is_empty() {
        state.rate_limiter.record_failure(ip);
        return Err(ApiError::Status(
            StatusCode::UNAUTHORIZED,
            "Token de autenticação ausente.".to_string(),
        ));
    }

    let submitted_hash = hash_token(token);
    let matched = {
        let cfg = state.config.read().expect("config lock poisoned");
        cfg.devices
            .iter()
            .find(|d| !d.revoked && constant_time_eq_str(&d.token_hash, &submitted_hash))
            .cloned()
    };

    match matched {
        Some(device) => {
            state.rate_limiter.record_success(ip);
            Ok(device)
        }
        None => {
            state.rate_limiter.record_failure(ip);
            state.push_audit("warn", format!("Token inválido/revogado bloqueado ({ip})"));
            warn!("Tentativa de acesso com token inválido/revogado de {ip}");
            Err(ApiError::Status(
                StatusCode::UNAUTHORIZED,
                "Dispositivo não autorizado ou revogado.".to_string(),
            ))
        }
    }
}

fn find_root(cfg: &AppConfig, root_id: &str) -> std::result::Result<SharedRoot, ApiError> {
    cfg.roots
        .iter()
        .find(|r| r.id == root_id)
        .cloned()
        .ok_or_else(|| ApiError::Status(StatusCode::NOT_FOUND, "Pasta raiz não encontrada.".to_string()))
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
    server_id: String,
    server_name: String,
}

async fn health_handler(State(state): State<ServerState>) -> Json<HealthResponse> {
    let cfg = state.config.read().expect("config lock poisoned");
    Json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
        server_id: cfg.server_id.clone(),
        server_name: cfg.server_name.clone(),
    })
}

#[derive(Deserialize)]
struct PairRequest {
    pairing_code: String,
    #[serde(default)]
    pin: String,
    device_name: String,
}

#[derive(Serialize)]
struct PairResponse {
    device_id: String,
    token: String,
    server_id: String,
    server_name: String,
    endpoints: Vec<String>,
}

#[derive(Serialize)]
struct PairChallengeResponse {
    server_nonce: String,
    requires_pin: bool,
    server_id: String,
    server_name: String,
}

#[derive(Deserialize)]
struct PairCodeRequest {
    server_nonce: String,
    client_proof: String,
    #[serde(default)]
    pin: String,
    device_name: String,
}

#[derive(Serialize)]
struct PairCodeResponse {
    device_id: String,
    token: String,
    server_id: String,
    server_name: String,
    server_proof: String,
    endpoints: Vec<String>,
}

async fn pair_challenge_handler(
    State(state): State<ServerState>,
    Extension(ClientAddr(ip)): Extension<ClientAddr>,
) -> std::result::Result<Json<PairChallengeResponse>, ApiError> {
    check_rate_limit(&state, ip)?;
    state.reload_if_changed();

    let nonce = state.pairing.issue_challenge_nonce().ok_or_else(|| {
        ApiError::Status(
            StatusCode::BAD_REQUEST,
            "Nenhum código de pareamento ativo no PC. Gere um novo código no computador.".to_string(),
        )
    })?;

    let cfg = state.config.read().expect("config lock poisoned");
    Ok(Json(PairChallengeResponse {
        server_nonce: nonce,
        requires_pin: cfg.pin_hash.is_some(),
        server_id: cfg.server_id.clone(),
        server_name: cfg.server_name.clone(),
    }))
}

async fn pair_code_handler(
    State(state): State<ServerState>,
    Extension(ClientAddr(ip)): Extension<ClientAddr>,
    Json(payload): Json<PairCodeRequest>,
) -> std::result::Result<Json<PairCodeResponse>, ApiError> {
    check_rate_limit(&state, ip)?;
    state.reload_if_changed();

    let device_name = payload.device_name.trim();
    if device_name.is_empty() || device_name.len() > 64 {
        return Err(ApiError::Status(
            StatusCode::BAD_REQUEST,
            "Nome do dispositivo inválido.".to_string(),
        ));
    }

    let pin_hash = {
        let cfg = state.config.read().expect("config lock poisoned");
        cfg.pin_hash.clone()
    };

    if let Some(expected_hash) = pin_hash.as_deref() {
        if !verify_pin(&payload.pin, expected_hash) {
            state.rate_limiter.record_failure(ip);
            warn!("Pareamento rápido recusado (PIN incorreto) vindo de {ip}");
            return Err(ApiError::Status(
                StatusCode::UNAUTHORIZED,
                "PIN inválido.".to_string(),
            ));
        }
    }

    let Some(secret) = state.pairing.verify_and_consume_link_proof(
        &payload.server_nonce,
        &payload.client_proof,
        &state.cert_sha256_bytes,
    ) else {
        state.rate_limiter.record_failure(ip);
        warn!("Pareamento rápido recusado (código inválido ou expirado) vindo de {ip}");
        return Err(ApiError::Status(
            StatusCode::UNAUTHORIZED,
            "Código de conexão inválido, já utilizado ou expirado.".to_string(),
        ));
    };

    state.rate_limiter.record_success(ip);
    let raw_token = generate_device_token();
    let device = PairedDevice {
        id: Uuid::new_v4().to_string(),
        name: device_name.to_string(),
        token_hash: hash_token(&raw_token),
        created_at: Utc::now().to_rfc3339(),
        last_seen_at: Some(Utc::now().to_rfc3339()),
        revoked: false,
    };

    let (server_id, server_name, port, public_host) = {
        let mut cfg = state.config.write().expect("config lock poisoned");
        cfg.devices.push(device.clone());
        if let Err(e) = cfg.save(&state.config_dir) {
            error!("Erro ao persistir dispositivo pareado: {e}");
            return Err(ApiError::Status(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Erro ao salvar pareamento no servidor.".to_string(),
            ));
        }
        (
            cfg.server_id.clone(),
            cfg.server_name.clone(),
            cfg.port(),
            cfg.public_host.clone(),
        )
    };
    state.update_mtime_after_save();

    let nonce_bytes = URL_SAFE_NO_PAD
        .decode(payload.server_nonce.trim().as_bytes())
        .unwrap_or_default();
    let mut ack_msg = Vec::with_capacity(23 + 32 + nonce_bytes.len() + raw_token.len());
    ack_msg.extend_from_slice(b"pasteshared-server-ack:");
    ack_msg.extend_from_slice(&state.cert_sha256_bytes);
    ack_msg.extend_from_slice(&nonce_bytes);
    ack_msg.extend_from_slice(raw_token.as_bytes());
    let server_proof = URL_SAFE_NO_PAD.encode(hmac_sha256(&secret, &ack_msg));

    let endpoints = discover_endpoints_with_tunnel(
        port,
        public_host.as_deref(),
        state.cloudflare.active_url().as_deref(),
    )
    .into_iter()
    .map(|e| e.url)
    .collect();

    state.push_audit(
        "ok",
        format!("Celular '{}' conectado via código rápido ({})", device.name, ip),
    );
    info!(
        "Dispositivo conectado por código rápido: '{}' ({}) de {}",
        device.name, device.id, ip
    );

    Ok(Json(PairCodeResponse {
        device_id: device.id,
        token: raw_token,
        server_id,
        server_name,
        server_proof,
        endpoints,
    }))
}

async fn pair_handler(
    State(state): State<ServerState>,
    Extension(ClientAddr(ip)): Extension<ClientAddr>,
    Json(payload): Json<PairRequest>,
) -> std::result::Result<Json<PairResponse>, ApiError> {
    check_rate_limit(&state, ip)?;
    state.reload_if_changed();

    let device_name = payload.device_name.trim();
    if device_name.is_empty() || device_name.len() > 64 {
        return Err(ApiError::Status(
            StatusCode::BAD_REQUEST,
            "Nome do dispositivo inválido.".to_string(),
        ));
    }

    let pin_hash = {
        let cfg = state.config.read().expect("config lock poisoned");
        cfg.pin_hash.clone()
    };

    if let Some(expected_hash) = pin_hash.as_deref() {
        if !verify_pin(&payload.pin, expected_hash) {
            state.rate_limiter.record_failure(ip);
            warn!("Pareamento recusado (PIN incorreto) vindo de {ip}");
            return Err(ApiError::Status(
                StatusCode::UNAUTHORIZED,
                "Código de pareamento ou PIN inválido/expirado.".to_string(),
            ));
        }
    }

    if !state.pairing.consume_if_valid(&payload.pairing_code) {
        state.rate_limiter.record_failure(ip);
        warn!("Pareamento recusado (código expirado ou inválido) vindo de {ip}");
        return Err(ApiError::Status(
            StatusCode::UNAUTHORIZED,
            "Código de pareamento ou PIN inválido/expirado.".to_string(),
        ));
    }

    state.rate_limiter.record_success(ip);
    let raw_token = generate_device_token();
    let device = PairedDevice {
        id: Uuid::new_v4().to_string(),
        name: device_name.to_string(),
        token_hash: hash_token(&raw_token),
        created_at: Utc::now().to_rfc3339(),
        last_seen_at: Some(Utc::now().to_rfc3339()),
        revoked: false,
    };

    let (server_id, server_name, port, public_host) = {
        let mut cfg = state.config.write().expect("config lock poisoned");
        cfg.devices.push(device.clone());
        if let Err(e) = cfg.save(&state.config_dir) {
            error!("Erro ao persistir dispositivo pareado: {e}");
            return Err(ApiError::Status(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Erro ao salvar pareamento no servidor.".to_string(),
            ));
        }
        (
            cfg.server_id.clone(),
            cfg.server_name.clone(),
            cfg.port(),
            cfg.public_host.clone(),
        )
    };
    state.update_mtime_after_save();

    let endpoints = discover_endpoints_with_tunnel(
        port,
        public_host.as_deref(),
        state.cloudflare.active_url().as_deref(),
    )
    .into_iter()
    .map(|e| e.url)
    .collect();

    state.push_audit(
        "ok",
        format!("Celular '{}' pareado ({})", device.name, ip),
    );
    info!(
        "Dispositivo pareado com sucesso: '{}' ({}) de {}",
        device.name, device.id, ip
    );

    Ok(Json(PairResponse {
        device_id: device.id,
        token: raw_token,
        server_id,
        server_name,
        endpoints,
    }))
}

async fn unpair_handler(
    State(state): State<ServerState>,
    Extension(ClientAddr(ip)): Extension<ClientAddr>,
    headers: HeaderMap,
) -> std::result::Result<StatusCode, ApiError> {
    let device = authenticate_device(&state, &headers, ip)?;
    {
        let mut cfg = state.config.write().expect("config lock poisoned");
        if let Some(d) = cfg.devices.iter_mut().find(|d| d.id == device.id) {
            d.revoked = true;
        }
        let _ = cfg.save(&state.config_dir);
    }
    state.update_mtime_after_save();
    info!("Dispositivo revogado por solicitação própria: '{}' ({})", device.name, device.id);
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
struct CapabilitiesDto {
    allow_upload: bool,
    allow_mkdir: bool,
    allow_rename: bool,
    allow_delete: bool,
    allow_power_commands: bool,
    max_upload_bytes: u64,
    max_zip_bytes: u64,
}

#[derive(Serialize)]
struct RootDto {
    id: String,
    name: String,
    read_only: bool,
}

#[derive(Serialize)]
struct InfoResponse {
    server_id: String,
    server_name: String,
    os: &'static str,
    capabilities: CapabilitiesDto,
    roots: Vec<RootDto>,
}

async fn info_handler(
    State(state): State<ServerState>,
    Extension(ClientAddr(ip)): Extension<ClientAddr>,
    headers: HeaderMap,
) -> std::result::Result<Json<InfoResponse>, ApiError> {
    let _device = authenticate_device(&state, &headers, ip)?;
    let cfg = state.config.read().expect("config lock poisoned");

    Ok(Json(InfoResponse {
        server_id: cfg.server_id.clone(),
        server_name: cfg.server_name.clone(),
        os: std::env::consts::OS,
        capabilities: CapabilitiesDto {
            allow_upload: cfg.permissions.allow_upload,
            allow_mkdir: cfg.permissions.allow_mkdir,
            allow_rename: cfg.permissions.allow_rename,
            allow_delete: cfg.permissions.allow_delete,
            allow_power_commands: cfg.permissions.allow_power_commands,
            max_upload_bytes: cfg.permissions.max_upload_bytes,
            max_zip_bytes: cfg.permissions.max_zip_bytes,
        },
        roots: cfg
            .roots
            .iter()
            .map(|r| RootDto {
                id: r.id.clone(),
                name: r.name.clone(),
                read_only: r.read_only,
            })
            .collect(),
    }))
}

#[derive(Deserialize)]
struct PowerRequest {
    action: String,
}

#[derive(Serialize)]
struct PowerResponse {
    status: &'static str,
    action: String,
}

async fn power_handler(
    State(state): State<ServerState>,
    Extension(ClientAddr(ip)): Extension<ClientAddr>,
    headers: HeaderMap,
    Json(body): Json<PowerRequest>,
) -> std::result::Result<Json<PowerResponse>, ApiError> {
    let device = authenticate_device(&state, &headers, ip)?;
    let allowed = {
        let cfg = state.config.read().expect("config lock poisoned");
        cfg.permissions.allow_power_commands
    };
    if !allowed {
        return Err(ApiError::Status(
            StatusCode::FORBIDDEN,
            "Comandos de energia pelo celular estão desabilitados neste computador.".to_string(),
        ));
    }

    let action = body.action.trim().to_lowercase();
    if !matches!(action.as_str(), "shutdown" | "hibernate" | "sleep") {
        return Err(ApiError::Status(
            StatusCode::BAD_REQUEST,
            "Ação de energia inválida. Use: shutdown, hibernate ou sleep.".to_string(),
        ));
    }

    state.push_audit(
        "warn",
        format!("Comando de energia '{}' enviado por '{}' ({})", action, device.name, ip),
    );
    info!("Comando de energia '{}' solicitado por '{}' ({})", action, device.name, ip);

    let action_bg = action.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
        execute_power_action(&action_bg);
    });

    Ok(Json(PowerResponse {
        status: "scheduled",
        action,
    }))
}

fn execute_power_action(action: &str) {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        match action {
            "shutdown" => {
                let _ = Command::new("shutdown")
                    .args(["/s", "/t", "3"])
                    .creation_flags(CREATE_NO_WINDOW)
                    .spawn();
            }
            "hibernate" => {
                let _ = Command::new("shutdown")
                    .arg("/h")
                    .creation_flags(CREATE_NO_WINDOW)
                    .spawn();
            }
            "sleep" => {
                #[link(name = "powrprof")]
                extern "system" {
                    fn SetSuspendState(hibernate: u8, force: u8, wakeup_events_disabled: u8) -> u8;
                }
                unsafe {
                    SetSuspendState(0, 0, 0);
                }
            }
            _ => {}
        }
    }

    #[cfg(target_os = "linux")]
    {
        use std::process::Command;
        match action {
            "shutdown" => {
                if Command::new("systemctl").arg("poweroff").status().is_err() {
                    let _ = Command::new("shutdown").args(["-h", "now"]).status();
                }
            }
            "hibernate" => {
                let _ = Command::new("systemctl").arg("hibernate").status();
            }
            "sleep" => {
                let _ = Command::new("systemctl").arg("suspend").status();
            }
            _ => {}
        }
    }
}

#[derive(Deserialize)]
struct PathQuery {
    root: String,
    #[serde(default)]
    path: String,
}

#[derive(Serialize)]
struct ListResponse {
    root_id: String,
    path: String,
    read_only: bool,
    entries: Vec<FileEntry>,
}

async fn list_handler(
    State(state): State<ServerState>,
    Extension(ClientAddr(ip)): Extension<ClientAddr>,
    headers: HeaderMap,
    Query(q): Query<PathQuery>,
) -> std::result::Result<Json<ListResponse>, ApiError> {
    let device = authenticate_device(&state, &headers, ip)?;
    let (root, allow_symlinks, effective_ro) = {
        let cfg = state.config.read().expect("config lock poisoned");
        let root = find_root(&cfg, &q.root)?;
        let ro = root.read_only || !cfg.permissions.allow_upload;
        (root, cfg.permissions.allow_symlinks, ro)
    };

    let rel_clean = q.path.trim_matches('/').to_string();
    let entries = tokio::task::spawn_blocking(move || list_directory(&root, &rel_clean, allow_symlinks))
        .await
        .map_err(|_| ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, "Erro interno".into()))??;

    info!(
        "Listagem '{}' ({}) -> root='{}' path='{}' ({} itens)",
        device.name,
        ip,
        q.root,
        q.path.trim_matches('/'),
        entries.len()
    );

    Ok(Json(ListResponse {
        root_id: q.root,
        path: q.path.trim_matches('/').to_string(),
        read_only: effective_ro,
        entries,
    }))
}

#[derive(Deserialize)]
struct SearchQuery {
    root: String,
    #[serde(default)]
    path: String,
    q: String,
}

#[derive(Serialize)]
struct SearchResponse {
    root_id: String,
    query: String,
    entries: Vec<FileEntry>,
}

async fn search_handler(
    State(state): State<ServerState>,
    Extension(ClientAddr(ip)): Extension<ClientAddr>,
    headers: HeaderMap,
    Query(params): Query<SearchQuery>,
) -> std::result::Result<Json<SearchResponse>, ApiError> {
    let device = authenticate_device(&state, &headers, ip)?;
    let (root, allow_symlinks) = {
        let cfg = state.config.read().expect("config lock poisoned");
        (find_root(&cfg, &params.root)?, cfg.permissions.allow_symlinks)
    };

    let rel_start = params.path.trim_matches('/').to_string();
    let query_str = params.q.clone();
    let entries = tokio::task::spawn_blocking(move || {
        search_in_root(&root, &rel_start, &query_str, allow_symlinks, 200)
    })
    .await
    .map_err(|_| ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, "Erro interno".into()))??;

    info!(
        "Busca '{}' ({}) -> root='{}' q='{}' ({} resultados)",
        device.name, ip, params.root, params.q, entries.len()
    );

    Ok(Json(SearchResponse {
        root_id: params.root,
        query: params.q,
        entries,
    }))
}

async fn download_handler(
    State(state): State<ServerState>,
    Extension(ClientAddr(ip)): Extension<ClientAddr>,
    headers: HeaderMap,
    Query(q): Query<PathQuery>,
) -> std::result::Result<Response, ApiError> {
    let device = authenticate_device(&state, &headers, ip)?;
    let (root, allow_symlinks) = {
        let cfg = state.config.read().expect("config lock poisoned");
        (find_root(&cfg, &q.root)?, cfg.permissions.allow_symlinks)
    };

    let rel_path = q.path.clone();
    let target = tokio::task::spawn_blocking(move || {
        resolve_existing_path(&root, &rel_path, allow_symlinks)
    })
    .await
    .map_err(|_| ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, "Erro interno".into()))??;

    let meta = tokio::fs::metadata(&target).await.map_err(|_| {
        ApiError::Status(StatusCode::NOT_FOUND, "Arquivo não encontrado.".to_string())
    })?;
    if !meta.is_file() {
        return Err(ApiError::Status(
            StatusCode::BAD_REQUEST,
            "O caminho solicitado é uma pasta. Use /archive para baixar como ZIP.".to_string(),
        ));
    }

    let total_size = meta.len();
    let file_name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("arquivo")
        .replace(['"', '\\', '\r', '\n'], "_");
    let mime = mime_guess::from_path(&target)
        .first_or_octet_stream()
        .essence_str()
        .to_string();

    let range_header = headers.get(header::RANGE).and_then(|h| h.to_str().ok());
    let mut file = tokio::fs::File::open(&target).await.map_err(|_| {
        ApiError::Status(StatusCode::FORBIDDEN, "Não foi possível abrir o arquivo.".to_string())
    })?;

    state.push_audit(
        "info",
        format!("Download '{}' por '{}' ({} bytes)", q.path, device.name, total_size),
    );
    info!(
        "Download '{}' ({}) -> root='{}' path='{}' ({} bytes)",
        device.name, ip, q.root, q.path, total_size
    );

    if let Some(range_str) = range_header {
        let parsed = HttpRange::parse(range_str, total_size).map_err(|_| {
            ApiError::Status(
                StatusCode::RANGE_NOT_SATISFIABLE,
                "Intervalo de bytes inválido.".to_string(),
            )
        })?;
        if let Some(first) = parsed.first() {
            let start = first.start;
            let len = first.length;
            let end = start + len - 1;
            file.seek(SeekFrom::Start(start)).await.map_err(|_| {
                ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, "Erro ao posicionar leitura.".into())
            })?;
            let limited = file.take(len);
            let stream = ReaderStream::with_capacity(limited, 64 * 1024);

            return Response::builder()
                .status(StatusCode::PARTIAL_CONTENT)
                .header(header::CONTENT_TYPE, mime)
                .header(header::ACCEPT_RANGES, "bytes")
                .header(header::CONTENT_LENGTH, len.to_string())
                .header(
                    header::CONTENT_RANGE,
                    format!("bytes {start}-{end}/{total_size}"),
                )
                .header(
                    header::CONTENT_DISPOSITION,
                    format!("attachment; filename=\"{file_name}\""),
                )
                .body(Body::from_stream(stream))
                .map_err(|_| ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, "Erro de resposta".into()));
        }
    }

    let stream = ReaderStream::with_capacity(file, 64 * 1024);
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, mime)
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_LENGTH, total_size.to_string())
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{file_name}\""),
        )
        .body(Body::from_stream(stream))
        .map_err(|_| ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, "Erro de resposta".into()))
}

struct TempFileCleanup(PathBuf);

impl Drop for TempFileCleanup {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

async fn archive_handler(
    State(state): State<ServerState>,
    Extension(ClientAddr(ip)): Extension<ClientAddr>,
    headers: HeaderMap,
    Query(q): Query<PathQuery>,
) -> std::result::Result<Response, ApiError> {
    let device = authenticate_device(&state, &headers, ip)?;
    let (root, allow_symlinks, max_zip_bytes, max_zip_files) = {
        let cfg = state.config.read().expect("config lock poisoned");
        (
            find_root(&cfg, &q.root)?,
            cfg.permissions.allow_symlinks,
            cfg.permissions.max_zip_bytes,
            cfg.permissions.max_zip_files,
        )
    };

    let rel_clean = q.path.trim_matches('/').to_string();
    let target = tokio::task::spawn_blocking(move || {
        resolve_existing_path(&root, &rel_clean, allow_symlinks)
    })
    .await
    .map_err(|_| ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, "Erro interno".into()))??;

    let archive_name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("arquivos")
        .replace(['"', '\\', '\r', '\n'], "_");

    let temp_zip_path = tokio::task::spawn_blocking(move || -> std::result::Result<PathBuf, ApiError> {
        let mut total_bytes: u64 = 0;
        let mut count: usize = 0;
        for entry_res in WalkDir::new(&target).follow_links(false) {
            let Ok(entry) = entry_res else { continue };
            if !allow_symlinks && entry.file_type().is_symlink() {
                continue;
            }
            if entry.file_type().is_file() {
                count += 1;
                if count > max_zip_files {
                    return Err(ApiError::Status(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        format!("Pasta excede o limite de {max_zip_files} arquivos para ZIP."),
                    ));
                }
                if let Ok(m) = entry.metadata() {
                    total_bytes = total_bytes.saturating_add(m.len());
                    if max_zip_bytes > 0 && total_bytes > max_zip_bytes {
                        return Err(ApiError::Status(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "Tamanho da pasta excede o limite configurado para download em ZIP.".to_string(),
                        ));
                    }
                }
            }
        }

        let temp_file = tempfile::Builder::new()
            .prefix("pasteshared-zip-")
            .suffix(".zip")
            .tempfile()
            .map_err(|e| {
                ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, format!("Erro ao criar ZIP temporário: {e}"))
            })?;
        let (file, path) = temp_file.keep().map_err(|e| {
            ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, format!("Erro ao manter arquivo temporário: {e}"))
        })?;

        let build_res = (|| -> anyhow::Result<()> {
            let mut zip = ZipWriter::new(file);
            let options = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
            let base_dir = target.parent().unwrap_or(&target);
            for entry_res in WalkDir::new(&target).follow_links(false) {
                let Ok(entry) = entry_res else { continue };
                if !allow_symlinks && entry.file_type().is_symlink() {
                    continue;
                }
                let Ok(rel) = entry.path().strip_prefix(base_dir) else {
                    continue;
                };
                let zip_path = crate::fs_jail::path_to_posix(rel);
                if zip_path.is_empty() {
                    continue;
                }
                if entry.file_type().is_dir() {
                    zip.add_directory(format!("{zip_path}/"), options)?;
                } else if entry.file_type().is_file() {
                    zip.start_file(zip_path, options)?;
                    let mut f = fs::File::open(entry.path())?;
                    std::io::copy(&mut f, &mut zip)?;
                }
            }
            zip.finish()?;
            Ok(())
        })();

        if let Err(e) = build_res {
            let _ = fs::remove_file(&path);
            return Err(ApiError::Status(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Erro ao compactar pasta: {e}"),
            ));
        }

        Ok(path)
    })
    .await
    .map_err(|_| ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, "Erro interno".into()))??;

    let zip_meta = tokio::fs::metadata(&temp_zip_path).await.map_err(|e| {
        let _ = fs::remove_file(&temp_zip_path);
        ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, format!("Erro no ZIP gerado: {e}"))
    })?;
    let zip_size = zip_meta.len();
    let zip_file = tokio::fs::File::open(&temp_zip_path).await.map_err(|e| {
        let _ = fs::remove_file(&temp_zip_path);
        ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, format!("Erro ao abrir ZIP: {e}"))
    })?;

    info!(
        "ZIP Archive '{}' ({}) -> root='{}' path='{}' ({} bytes)",
        device.name, ip, q.root, q.path, zip_size
    );

    let cleanup = Arc::new(TempFileCleanup(temp_zip_path));
    let stream = ReaderStream::with_capacity(zip_file, 64 * 1024).map(move |chunk| {
        let _keep = &cleanup;
        chunk
    });

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/zip")
        .header(header::CONTENT_LENGTH, zip_size.to_string())
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{archive_name}.zip\""),
        )
        .body(Body::from_stream(stream))
        .map_err(|_| ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, "Erro de resposta".into()))
}

#[derive(Deserialize)]
struct UploadQuery {
    root: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    overwrite: bool,
}

#[derive(Serialize)]
struct UploadResponse {
    uploaded: Vec<String>,
}

async fn upload_handler(
    State(state): State<ServerState>,
    Extension(ClientAddr(ip)): Extension<ClientAddr>,
    headers: HeaderMap,
    Query(q): Query<UploadQuery>,
    mut multipart: Multipart,
) -> std::result::Result<Json<UploadResponse>, ApiError> {
    let device = authenticate_device(&state, &headers, ip)?;
    let (root, allow_upload, allow_symlinks, max_upload_bytes) = {
        let cfg = state.config.read().expect("config lock poisoned");
        let root = find_root(&cfg, &q.root)?;
        (
            root,
            cfg.permissions.allow_upload,
            cfg.permissions.allow_symlinks,
            cfg.permissions.max_upload_bytes,
        )
    };

    if !allow_upload || root.read_only {
        return Err(ApiError::Status(
            StatusCode::FORBIDDEN,
            "Envio de arquivos (upload) está desabilitado nesta pasta do PC.".to_string(),
        ));
    }

    let mut uploaded = Vec::new();
    while let Some(mut field) = multipart.next_field().await.map_err(|e| {
        ApiError::Status(StatusCode::BAD_REQUEST, format!("Multipart inválido: {e}"))
    })? {
        let raw_name = field.file_name().unwrap_or("upload.bin").to_string();
        let safe_name = sanitize_filename_only(&raw_name)?;

        let root_clone = root.clone();
        let parent_rel = q.path.clone();
        let name_clone = safe_name.clone();
        let (target_path, rel_created) = tokio::task::spawn_blocking(move || {
            resolve_new_child_path(&root_clone, &parent_rel, &name_clone, allow_symlinks)
        })
        .await
        .map_err(|_| ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, "Erro interno".into()))??;

        if target_path.exists() && !q.overwrite {
            return Err(ApiError::Status(
                StatusCode::CONFLICT,
                format!("O arquivo '{safe_name}' já existe."),
            ));
        }

        let part_name = format!(".{safe_name}.pasteshared.{}.part", Uuid::new_v4());
        let part_path = target_path
            .parent()
            .unwrap_or(&root.path)
            .join(part_name);

        let mut out_file = tokio::fs::File::create(&part_path).await.map_err(|e| {
            ApiError::Status(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Erro ao criar arquivo temporário: {e}"),
            )
        })?;

        let mut written: u64 = 0;
        let write_result: std::result::Result<(), ApiError> = async {
            while let Some(chunk) = field.chunk().await.map_err(|e| {
                ApiError::Status(StatusCode::BAD_REQUEST, format!("Falha no fluxo de upload: {e}"))
            })? {
                written = written.saturating_add(chunk.len() as u64);
                if max_upload_bytes > 0 && written > max_upload_bytes {
                    return Err(ApiError::Status(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "Arquivo excede o limite máximo de upload configurado no PC.".to_string(),
                    ));
                }
                out_file.write_all(&chunk).await.map_err(|e| {
                    ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, format!("Erro de gravação: {e}"))
                })?;
            }
            out_file.flush().await.map_err(|e| {
                ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, format!("Erro ao finalizar arquivo: {e}"))
            })?;
            Ok(())
        }
        .await;

        drop(out_file);
        if let Err(err) = write_result {
            let _ = tokio::fs::remove_file(&part_path).await;
            return Err(err);
        }

        if let Err(e) = tokio::fs::rename(&part_path, &target_path).await {
            let _ = tokio::fs::remove_file(&part_path).await;
            return Err(ApiError::Status(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Erro ao salvar arquivo final: {e}"),
            ));
        }

        info!(
            "Upload '{}' ({}) -> root='{}' path='{}' ({} bytes)",
            device.name, ip, q.root, rel_created, written
        );
        uploaded.push(rel_created);
    }

    if uploaded.is_empty() {
        return Err(ApiError::Status(
            StatusCode::BAD_REQUEST,
            "Nenhum arquivo enviado no formulário.".to_string(),
        ));
    }

    Ok(Json(UploadResponse { uploaded }))
}

#[derive(Deserialize)]
struct MkdirRequest {
    root_id: String,
    #[serde(default)]
    parent_path: String,
    name: String,
}

async fn mkdir_handler(
    State(state): State<ServerState>,
    Extension(ClientAddr(ip)): Extension<ClientAddr>,
    headers: HeaderMap,
    Json(body): Json<MkdirRequest>,
) -> std::result::Result<StatusCode, ApiError> {
    let device = authenticate_device(&state, &headers, ip)?;
    let (root, allow_mkdir, allow_symlinks) = {
        let cfg = state.config.read().expect("config lock poisoned");
        (
            find_root(&cfg, &body.root_id)?,
            cfg.permissions.allow_mkdir,
            cfg.permissions.allow_symlinks,
        )
    };
    if !allow_mkdir || root.read_only {
        return Err(ApiError::Status(
            StatusCode::FORBIDDEN,
            "Criação de pastas desabilitada no PC.".to_string(),
        ));
    }

    let name = body.name.trim().to_string();
    let (target, rel) = tokio::task::spawn_blocking(move || {
        resolve_new_child_path(&root, &body.parent_path, &name, allow_symlinks)
    })
    .await
    .map_err(|_| ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, "Erro interno".into()))??;

    if target.exists() {
        return Err(ApiError::Status(
            StatusCode::CONFLICT,
            "Já existe um item com esse nome.".to_string(),
        ));
    }

    tokio::fs::create_dir(&target).await.map_err(|e| {
        ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, format!("Erro ao criar pasta: {e}"))
    })?;

    info!("Mkdir '{}' ({}) -> root='{}' path='{}'", device.name, ip, body.root_id, rel);
    Ok(StatusCode::CREATED)
}

#[derive(Deserialize)]
struct RenameRequest {
    root_id: String,
    path: String,
    new_name: String,
}

async fn rename_handler(
    State(state): State<ServerState>,
    Extension(ClientAddr(ip)): Extension<ClientAddr>,
    headers: HeaderMap,
    Json(body): Json<RenameRequest>,
) -> std::result::Result<StatusCode, ApiError> {
    let device = authenticate_device(&state, &headers, ip)?;
    let (root, allow_rename, allow_symlinks) = {
        let cfg = state.config.read().expect("config lock poisoned");
        (
            find_root(&cfg, &body.root_id)?,
            cfg.permissions.allow_rename,
            cfg.permissions.allow_symlinks,
        )
    };
    if !allow_rename || root.read_only {
        return Err(ApiError::Status(
            StatusCode::FORBIDDEN,
            "Renomear itens está desabilitado no PC.".to_string(),
        ));
    }

    let new_name = body.new_name.trim().to_string();
    validate_segment(&new_name)?;
    let (parent_rel, _) = split_parent_rel(&body.path)?;

    let root_clone = root.clone();
    let old_rel = body.path.clone();
    let src = tokio::task::spawn_blocking(move || {
        resolve_existing_path(&root_clone, &old_rel, allow_symlinks)
    })
    .await
    .map_err(|_| ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, "Erro interno".into()))??;

    let (dst, _) = tokio::task::spawn_blocking(move || {
        resolve_new_child_path(&root, &parent_rel, &new_name, allow_symlinks)
    })
    .await
    .map_err(|_| ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, "Erro interno".into()))??;

    if dst.exists() {
        return Err(ApiError::Status(
            StatusCode::CONFLICT,
            "Já existe um item com o novo nome.".to_string(),
        ));
    }

    tokio::fs::rename(&src, &dst).await.map_err(|e| {
        ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, format!("Erro ao renomear: {e}"))
    })?;

    info!("Rename '{}' ({}) -> root='{}' path='{}'", device.name, ip, body.root_id, body.path);
    Ok(StatusCode::OK)
}

async fn delete_handler(
    State(state): State<ServerState>,
    Extension(ClientAddr(ip)): Extension<ClientAddr>,
    headers: HeaderMap,
    Query(q): Query<PathQuery>,
) -> std::result::Result<StatusCode, ApiError> {
    let device = authenticate_device(&state, &headers, ip)?;
    let (root, allow_delete, allow_symlinks) = {
        let cfg = state.config.read().expect("config lock poisoned");
        (
            find_root(&cfg, &q.root)?,
            cfg.permissions.allow_delete,
            cfg.permissions.allow_symlinks,
        )
    };
    if !allow_delete || root.read_only {
        return Err(ApiError::Status(
            StatusCode::FORBIDDEN,
            "Exclusão de arquivos está desabilitada no PC.".to_string(),
        ));
    }

    let _ = split_parent_rel(&q.path)?; // rejects deleting root itself
    let root_canon = canonicalize_clean(&root.path).map_err(|_| {
        ApiError::Status(StatusCode::NOT_FOUND, "Pasta raiz não encontrada.".to_string())
    })?;

    let rel = q.path.clone();
    let target = tokio::task::spawn_blocking(move || {
        resolve_existing_path(&root, &rel, allow_symlinks)
    })
    .await
    .map_err(|_| ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, "Erro interno".into()))??;

    if target == root_canon {
        return Err(ApiError::Status(
            StatusCode::FORBIDDEN,
            "Não é permitido excluir a pasta raiz.".to_string(),
        ));
    }

    let meta = tokio::fs::symlink_metadata(&target).await.map_err(|_| {
        ApiError::Status(StatusCode::NOT_FOUND, "Item não encontrado.".to_string())
    })?;

    if meta.is_dir() {
        tokio::fs::remove_dir_all(&target).await.map_err(|e| {
            ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, format!("Erro ao excluir pasta: {e}"))
        })?;
    } else {
        tokio::fs::remove_file(&target).await.map_err(|e| {
            ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR, format!("Erro ao excluir arquivo: {e}"))
        })?;
    }

    info!("Delete '{}' ({}) -> root='{}' path='{}'", device.name, ip, q.root, q.path);
    Ok(StatusCode::NO_CONTENT)
}
