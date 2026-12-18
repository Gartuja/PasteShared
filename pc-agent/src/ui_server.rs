use anyhow::{Context, Result};
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use qrcode::render::svg;
use qrcode::QrCode;
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

use crate::config::{AppConfig, PairedDevice, PermissionsConfig};
use crate::net::{
    detect_lan_ipv4s, detect_tailscale_ipv4, discover_endpoints_with_tunnel, query_tailscale_status,
    run_tailscale_up, TailscaleStatus,
};
use crate::security::{constant_time_eq_str, generate_device_token, hash_pin, PairingManager};
use crate::server::{AuditLogEntry, ServerState};
use crate::service::install_autostart;
use crate::tls::ensure_or_load_tls;
use crate::tray::pick_native_folder;
use crate::tunnel::{extract_trycloudflare_slug, CloudflareStatus};
use crate::updater::{check_for_updates, download_and_install_update, UpdateCheckResult};

const INDEX_HTML: &str = include_str!("ui/index.html");

#[derive(Clone, Default, Serialize)]
pub struct UiPairingSnapshot {
    pub tailscale_code: Option<String>,
    pub lan_code: Option<String>,
    pub alt_code: String,
    pub uri: String,
    pub expires_in_secs: u64,
}

#[derive(Clone)]
struct LivePairingStore {
    tailscale_code: Option<String>,
    lan_code: Option<String>,
    alt_code: String,
    uri: String,
    expires_at: Instant,
}

#[derive(Clone)]
pub struct UiState {
    pub server_state: ServerState,
    pub ui_token: String,
    pub ui_port: u16,
    pub shutdown_tx: tokio::sync::watch::Sender<bool>,
    pub show_window_tx: Option<mpsc::UnboundedSender<()>>,
    live_pairing: Arc<Mutex<Option<LivePairingStore>>>,
}

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

struct UiError(StatusCode, String);

impl IntoResponse for UiError {
    fn into_response(self) -> Response {
        (self.0, Json(ErrorBody { error: self.1 })).into_response()
    }
}

#[derive(Serialize)]
struct RootUiDto {
    id: String,
    name: String,
    path: String,
    read_only: bool,
}

#[derive(Serialize)]
struct UiStateResponse {
    version: &'static str,
    server_id: String,
    server_name: String,
    bind_addr: String,
    cert_sha256: String,
    requires_pin: bool,
    public_host: Option<String>,
    is_windows: bool,
    permissions: PermissionsConfig,
    roots: Vec<RootUiDto>,
    devices: Vec<PairedDevice>,
    tailscale: TailscaleStatus,
    cloudflare: CloudflareStatus,
    lan_ips: Vec<String>,
    pairing: UiPairingSnapshot,
    audit_log: Vec<AuditLogEntry>,
}

#[derive(Serialize)]
struct PairingPayloadDto {
    v: u8,
    id: String,
    name: String,
    fp: String,
    code: String,
    ep: Vec<String>,
}

pub fn issue_ui_pairing_snapshot(
    cfg: &AppConfig,
    pairing: &PairingManager,
    cloudflare_url: Option<&str>,
    ttl: Duration,
) -> Result<(UiPairingSnapshot, Option<String>)> {
    let ts_ip = detect_tailscale_ipv4();
    let lan_ip = detect_lan_ipv4s().into_iter().next();
    let primary_ip = ts_ip.or(lan_ip);
    let secondary_lan = if ts_ip.is_some() { lan_ip } else { None };

    let ticket = pairing.issue_ticket_for_endpoints(ttl, primary_ip, secondary_lan, cfg.port())?;

    let tailscale_code = if ts_ip.is_some() {
        ticket.link_code.clone()
    } else {
        None
    };

    let lan_code = if ts_ip.is_none() {
        ticket.link_code.clone()
    } else {
        ticket.lan_link_code.clone()
    };

    let endpoints: Vec<String> =
        discover_endpoints_with_tunnel(cfg.port(), cfg.public_host.as_deref(), cloudflare_url)
            .into_iter()
            .map(|e| e.url)
            .collect();

    let payload = PairingPayloadDto {
        v: 1,
        id: cfg.server_id.clone(),
        name: cfg.server_name.clone(),
        fp: cfg.tls.cert_sha256.clone(),
        code: ticket.code.clone(),
        ep: endpoints,
    };
    let json = serde_json::to_string(&payload)?;
    let encoded = URL_SAFE_NO_PAD.encode(json.as_bytes());
    let uri = format!("pasteshared://pair?d={encoded}");

    let snap = UiPairingSnapshot {
        tailscale_code,
        lan_code,
        alt_code: ticket.code,
        uri,
        expires_in_secs: ttl.as_secs(),
    };
    let cf_slug = cloudflare_url.and_then(extract_trycloudflare_slug);
    Ok((snap, cf_slug))
}

fn check_ui_auth(
    state: &UiState,
    headers: &HeaderMap,
    query_token: Option<&str>,
) -> std::result::Result<(), UiError> {
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|h| h.to_str().ok()) {
        let expected_origin = format!("http://127.0.0.1:{}", state.ui_port);
        if origin != expected_origin {
            return Err(UiError(StatusCode::FORBIDDEN, "Origem não autorizada.".into()));
        }
    }

    let provided = headers
        .get("X-PasteShared-UI")
        .and_then(|h| h.to_str().ok())
        .or(query_token)
        .unwrap_or("");

    if !constant_time_eq_str(provided, &state.ui_token) {
        return Err(UiError(StatusCode::UNAUTHORIZED, "Token de sessão UI inválido.".into()));
    }
    Ok(())
}

fn refresh_live_pairing(state: &UiState) -> std::result::Result<UiPairingSnapshot, UiError> {
    let cfg = state
        .server_state
        .config
        .read()
        .expect("config lock poisoned")
        .clone();
    let cf_url = state.server_state.cloudflare.active_url();
    let (snap, _) = issue_ui_pairing_snapshot(
        &cfg,
        &state.server_state.pairing,
        cf_url.as_deref(),
        Duration::from_secs(600),
    )
    .map_err(|e| UiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let mut guard = state.live_pairing.lock().expect("live pairing lock poisoned");
    *guard = Some(LivePairingStore {
        tailscale_code: snap.tailscale_code.clone(),
        lan_code: snap.lan_code.clone(),
        alt_code: snap.alt_code.clone(),
        uri: snap.uri.clone(),
        expires_at: Instant::now() + Duration::from_secs(600),
    });
    Ok(snap)
}

fn get_or_issue_live_pairing(state: &UiState) -> std::result::Result<UiPairingSnapshot, UiError> {
    {
        let guard = state.live_pairing.lock().expect("live pairing lock poisoned");
        if let Some(lp) = guard.as_ref() {
            let now = Instant::now();
            if now < lp.expires_at {
                return Ok(UiPairingSnapshot {
                    tailscale_code: lp.tailscale_code.clone(),
                    lan_code: lp.lan_code.clone(),
                    alt_code: lp.alt_code.clone(),
                    uri: lp.uri.clone(),
                    expires_in_secs: lp.expires_at.duration_since(now).as_secs(),
                });
            }
        }
    }
    refresh_live_pairing(state)
}

pub async fn start_ui_server(
    server_state: ServerState,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    show_window_tx: Option<mpsc::UnboundedSender<()>>,
) -> Result<(u16, String, String)> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .context("Falha ao abrir servidor de interface local")?;
    let local_addr: SocketAddr = listener.local_addr()?;
    let ui_port = local_addr.port();
    let ui_token = generate_device_token();
    let ui_url = format!("http://127.0.0.1:{ui_port}/#token={ui_token}");

    let ui_state = UiState {
        server_state,
        ui_token: ui_token.clone(),
        ui_port,
        shutdown_tx: shutdown_tx.clone(),
        show_window_tx,
        live_pairing: Arc::new(Mutex::new(None)),
    };
    let _ = refresh_live_pairing(&ui_state);

    let router = Router::new()
        .route("/", get(index_handler))
        .route("/api/ui/ping", get(ping_handler))
        .route("/api/ui/show-window", post(show_window_handler))
        .route("/api/ui/state", get(state_handler))
        .route("/api/ui/qr.svg", get(qr_svg_handler))
        .route("/api/ui/pair", post(pair_handler))
        .route("/api/ui/pick-folder", post(pick_folder_handler))
        .route("/api/ui/roots/add", post(add_root_handler))
        .route("/api/ui/roots/remove", post(remove_root_handler))
        .route("/api/ui/roots/toggle-ro", post(toggle_root_ro_handler))
        .route("/api/ui/permissions", post(permissions_handler))
        .route("/api/ui/devices/revoke", post(revoke_device_handler))
        .route("/api/ui/tailscale/connect", post(tailscale_connect_handler))
        .route("/api/ui/tailscale/install", post(tailscale_install_handler))
        .route("/api/ui/cloudflare/start", post(cloudflare_start_handler))
        .route("/api/ui/cloudflare/stop", post(cloudflare_stop_handler))
        .route("/api/ui/cloudflare/install", post(cloudflare_install_handler))
        .route("/api/ui/service/install", post(service_install_handler))
        .route("/api/ui/update/check", get(update_check_handler))
        .route("/api/ui/update/apply", post(update_apply_handler))
        .route("/api/ui/shutdown", post(shutdown_handler))
        .with_state(ui_state);

    let mut shutdown_rx = shutdown_tx.subscribe();
    tokio::spawn(async move {
        let server = axum::serve(listener, router).with_graceful_shutdown(async move {
            let _ = shutdown_rx.changed().await;
        });
        let _ = server.await;
    });

    Ok((ui_port, ui_token, ui_url))
}

async fn index_handler() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn ping_handler() -> &'static str {
    "ok"
}

async fn show_window_handler(
    State(state): State<UiState>,
    headers: HeaderMap,
) -> std::result::Result<StatusCode, UiError> {
    check_ui_auth(&state, &headers, None)?;
    if let Some(tx) = &state.show_window_tx {
        let _ = tx.send(());
    }
    Ok(StatusCode::OK)
}

async fn state_handler(
    State(state): State<UiState>,
    headers: HeaderMap,
) -> std::result::Result<Json<UiStateResponse>, UiError> {
    check_ui_auth(&state, &headers, None)?;
    state.server_state.reload_if_changed();

    let pairing = get_or_issue_live_pairing(&state)?;
    let cfg = state
        .server_state
        .config
        .read()
        .expect("config lock poisoned")
        .clone();
    let audit_log = state
        .server_state
        .audit_log
        .read()
        .expect("audit lock poisoned")
        .iter()
        .cloned()
        .collect();

    let cloudflare = state.server_state.cloudflare.status();
    let (tailscale, lan_ips) = tokio::task::spawn_blocking(|| {
        (
            query_tailscale_status(),
            detect_lan_ipv4s()
                .into_iter()
                .map(|ip| ip.to_string())
                .collect::<Vec<_>>(),
        )
    })
    .await
    .map_err(|_| UiError(StatusCode::INTERNAL_SERVER_ERROR, "Erro interno".into()))?;

    Ok(Json(UiStateResponse {
        version: env!("CARGO_PKG_VERSION"),
        server_id: cfg.server_id,
        server_name: cfg.server_name,
        bind_addr: cfg.bind_addr,
        cert_sha256: cfg.tls.cert_sha256,
        requires_pin: cfg.pin_hash.is_some(),
        public_host: cfg.public_host,
        is_windows: cfg!(windows),
        permissions: cfg.permissions,
        roots: cfg
            .roots
            .into_iter()
            .map(|r| RootUiDto {
                id: r.id,
                name: r.name,
                path: r.path.display().to_string(),
                read_only: r.read_only,
            })
            .collect(),
        devices: cfg.devices,
        tailscale,
        cloudflare,
        lan_ips,
        pairing,
        audit_log,
    }))
}

#[derive(Deserialize)]
struct QrQuery {
    token: Option<String>,
}

async fn qr_svg_handler(
    State(state): State<UiState>,
    headers: HeaderMap,
    Query(q): Query<QrQuery>,
) -> std::result::Result<Response, UiError> {
    check_ui_auth(&state, &headers, q.token.as_deref())?;
    let snap = get_or_issue_live_pairing(&state)?;
    let code = QrCode::new(snap.uri.as_bytes())
        .map_err(|e| UiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let svg_str = code
        .render::<svg::Color>()
        .min_dimensions(180, 180)
        .dark_color(svg::Color("#0f172a"))
        .light_color(svg::Color("#ffffff"))
        .build();

    let mut resp = Response::new(axum::body::Body::from(svg_str));
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("image/svg+xml; charset=utf-8"),
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

async fn pair_handler(
    State(state): State<UiState>,
    headers: HeaderMap,
) -> std::result::Result<Json<UiPairingSnapshot>, UiError> {
    check_ui_auth(&state, &headers, None)?;
    let snap = refresh_live_pairing(&state)?;
    state.server_state.push_audit("info", "Novo código de conexão gerado.");
    Ok(Json(snap))
}

#[derive(Serialize)]
struct PickFolderResp {
    cancelled: bool,
}

async fn pick_folder_handler(
    State(state): State<UiState>,
    headers: HeaderMap,
) -> std::result::Result<Json<PickFolderResp>, UiError> {
    check_ui_auth(&state, &headers, None)?;
    let maybe_path = tokio::task::spawn_blocking(pick_native_folder)
        .await
        .map_err(|_| UiError(StatusCode::INTERNAL_SERVER_ERROR, "Erro interno".into()))?;

    let Some(path) = maybe_path else {
        return Ok(Json(PickFolderResp { cancelled: true }));
    };

    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("Pasta")
        .to_string();

    {
        let mut cfg = state
            .server_state
            .config
            .write()
            .expect("config lock poisoned");
        cfg.add_root(name.clone(), path, false)
            .map_err(|e| UiError(StatusCode::BAD_REQUEST, e.to_string()))?;
        cfg.save(&state.server_state.config_dir)
            .map_err(|e| UiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    }
    state
        .server_state
        .push_audit("ok", format!("Pasta compartilhada adicionada: {name}"));
    Ok(Json(PickFolderResp { cancelled: false }))
}

#[derive(Deserialize)]
struct AddRootBody {
    path: String,
    name: Option<String>,
}

async fn add_root_handler(
    State(state): State<UiState>,
    headers: HeaderMap,
    Json(body): Json<AddRootBody>,
) -> std::result::Result<StatusCode, UiError> {
    check_ui_auth(&state, &headers, None)?;
    let p = PathBuf::from(body.path.trim());
    let name = body
        .name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            p.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("Pasta")
                .to_string()
        });
    {
        let mut cfg = state
            .server_state
            .config
            .write()
            .expect("config lock poisoned");
        cfg.add_root(name.clone(), p, false)
            .map_err(|e| UiError(StatusCode::BAD_REQUEST, e.to_string()))?;
        cfg.save(&state.server_state.config_dir)
            .map_err(|e| UiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    }
    state
        .server_state
        .push_audit("ok", format!("Pasta compartilhada adicionada: {name}"));
    Ok(StatusCode::CREATED)
}

#[derive(Deserialize)]
struct IdBody {
    id: String,
}

async fn remove_root_handler(
    State(state): State<UiState>,
    headers: HeaderMap,
    Json(body): Json<IdBody>,
) -> std::result::Result<StatusCode, UiError> {
    check_ui_auth(&state, &headers, None)?;
    {
        let mut cfg = state
            .server_state
            .config
            .write()
            .expect("config lock poisoned");
        cfg.remove_root(&body.id)
            .ok_or_else(|| UiError(StatusCode::NOT_FOUND, "Pasta não encontrada.".into()))?;
        cfg.save(&state.server_state.config_dir)
            .map_err(|e| UiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct ToggleRootRoBody {
    id: String,
    read_only: bool,
}

async fn toggle_root_ro_handler(
    State(state): State<UiState>,
    headers: HeaderMap,
    Json(body): Json<ToggleRootRoBody>,
) -> std::result::Result<StatusCode, UiError> {
    check_ui_auth(&state, &headers, None)?;
    {
        let mut cfg = state
            .server_state
            .config
            .write()
            .expect("config lock poisoned");
        let root = cfg
            .roots
            .iter_mut()
            .find(|r| r.id == body.id)
            .ok_or_else(|| UiError(StatusCode::NOT_FOUND, "Pasta não encontrada.".into()))?;
        root.read_only = body.read_only;
        cfg.save(&state.server_state.config_dir)
            .map_err(|e| UiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    }
    Ok(StatusCode::OK)
}

#[derive(Deserialize)]
struct PermissionsBody {
    allow_upload: Option<bool>,
    allow_mkdir: Option<bool>,
    allow_rename: Option<bool>,
    allow_delete: Option<bool>,
    allow_power_commands: Option<bool>,
    allow_symlinks: Option<bool>,
    public_host: Option<String>,
    new_pin: Option<String>,
    clear_pin: Option<bool>,
}

async fn permissions_handler(
    State(state): State<UiState>,
    headers: HeaderMap,
    Json(body): Json<PermissionsBody>,
) -> std::result::Result<StatusCode, UiError> {
    check_ui_auth(&state, &headers, None)?;
    let mut regen_cert = false;
    {
        let mut cfg = state
            .server_state
            .config
            .write()
            .expect("config lock poisoned");
        if let Some(v) = body.allow_upload {
            cfg.permissions.allow_upload = v;
        }
        if let Some(v) = body.allow_mkdir {
            cfg.permissions.allow_mkdir = v;
        }
        if let Some(v) = body.allow_rename {
            cfg.permissions.allow_rename = v;
        }
        if let Some(v) = body.allow_delete {
            cfg.permissions.allow_delete = v;
        }
        if let Some(v) = body.allow_power_commands {
            cfg.permissions.allow_power_commands = v;
        }
        if let Some(v) = body.allow_symlinks {
            cfg.permissions.allow_symlinks = v;
        }
        if let Some(host) = body.public_host {
            let trimmed = host.trim().to_string();
            let next = if trimmed.is_empty() { None } else { Some(trimmed) };
            if cfg.public_host != next {
                cfg.public_host = next;
                regen_cert = true;
            }
        }
        if body.clear_pin == Some(true) {
            cfg.pin_hash = None;
        } else if let Some(pin) = body.new_pin {
            let h = hash_pin(&pin).map_err(|e| UiError(StatusCode::BAD_REQUEST, e.to_string()))?;
            cfg.pin_hash = Some(h);
        }

        if regen_cert {
            let (def_cert, def_key) =
                crate::config::default_cert_paths(&state.server_state.config_dir);
            let cert_p = cfg.tls.cert_path.clone().unwrap_or(def_cert);
            let key_p = cfg.tls.key_path.clone().unwrap_or(def_key);
            if let Ok(tls) = ensure_or_load_tls(
                &cert_p,
                &key_p,
                &cfg.server_name,
                cfg.public_host.as_deref(),
                true,
            ) {
                cfg.tls.cert_sha256 = tls.cert_sha256;
            }
        }

        cfg.save(&state.server_state.config_dir)
            .map_err(|e| UiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    }
    if regen_cert {
        let _ = refresh_live_pairing(&state);
    }
    state
        .server_state
        .push_audit("info", "Configurações de segurança atualizadas.");
    Ok(StatusCode::OK)
}

#[derive(Deserialize)]
struct RevokeBody {
    id: String,
    revoked: bool,
}

async fn revoke_device_handler(
    State(state): State<UiState>,
    headers: HeaderMap,
    Json(body): Json<RevokeBody>,
) -> std::result::Result<StatusCode, UiError> {
    check_ui_auth(&state, &headers, None)?;
    {
        let mut cfg = state
            .server_state
            .config
            .write()
            .expect("config lock poisoned");
        let dev = cfg
            .devices
            .iter_mut()
            .find(|d| d.id == body.id)
            .ok_or_else(|| UiError(StatusCode::NOT_FOUND, "Dispositivo não encontrado.".into()))?;
        dev.revoked = body.revoked;
        cfg.save(&state.server_state.config_dir)
            .map_err(|e| UiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    }
    state.server_state.push_audit(
        if body.revoked { "warn" } else { "ok" },
        format!(
            "Dispositivo {} {}",
            body.id,
            if body.revoked { "revogado" } else { "reativado" }
        ),
    );
    Ok(StatusCode::OK)
}

async fn tailscale_connect_handler(
    State(state): State<UiState>,
    headers: HeaderMap,
) -> std::result::Result<StatusCode, UiError> {
    check_ui_auth(&state, &headers, None)?;
    tokio::task::spawn_blocking(run_tailscale_up)
        .await
        .map_err(|_| UiError(StatusCode::INTERNAL_SERVER_ERROR, "Erro interno".into()))?
        .map_err(|e| UiError(StatusCode::BAD_REQUEST, e.to_string()))?;
    let _ = refresh_live_pairing(&state);
    state
        .server_state
        .push_audit("ok", "Tailscale conectado.");
    Ok(StatusCode::OK)
}

async fn tailscale_install_handler(
    State(state): State<UiState>,
    headers: HeaderMap,
) -> std::result::Result<StatusCode, UiError> {
    check_ui_auth(&state, &headers, None)?;
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        tokio::task::spawn_blocking(|| {
            Command::new("winget")
                .args([
                    "install",
                    "--id",
                    "Tailscale.Tailscale",
                    "-e",
                    "--accept-package-agreements",
                    "--accept-source-agreements",
                ])
                .creation_flags(0x0800_0000)
                .status()
        })
        .await
        .map_err(|_| UiError(StatusCode::INTERNAL_SERVER_ERROR, "Erro ao executar winget".into()))?
        .map_err(|e| UiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        return Ok(StatusCode::OK);
    }
    #[cfg(not(target_os = "windows"))]
    Err(UiError(
        StatusCode::BAD_REQUEST,
        "No Linux instale com: curl -fsSL https://tailscale.com/install.sh | sh".into(),
    ))
}

async fn cloudflare_start_handler(
    State(state): State<UiState>,
    headers: HeaderMap,
) -> std::result::Result<Json<CloudflareStatus>, UiError> {
    check_ui_auth(&state, &headers, None)?;
    let port = {
        let cfg = state.server_state.config.read().expect("config lock poisoned");
        cfg.port()
    };
    let cf = state.server_state.cloudflare.clone();
    let st = tokio::task::spawn_blocking(move || cf.start_quick_tunnel(port))
        .await
        .map_err(|_| UiError(StatusCode::INTERNAL_SERVER_ERROR, "Erro interno".into()))?
        .map_err(|e| UiError(StatusCode::BAD_REQUEST, e.to_string()))?;
    let _ = refresh_live_pairing(&state);
    if let Some(ref url) = st.url {
        state
            .server_state
            .push_audit("ok", format!("Túnel Cloudflare ativo: {url}"));
    }
    Ok(Json(st))
}

async fn cloudflare_stop_handler(
    State(state): State<UiState>,
    headers: HeaderMap,
) -> std::result::Result<StatusCode, UiError> {
    check_ui_auth(&state, &headers, None)?;
    state.server_state.cloudflare.stop();
    let _ = refresh_live_pairing(&state);
    state
        .server_state
        .push_audit("info", "Túnel Cloudflare encerrado.");
    Ok(StatusCode::OK)
}

async fn cloudflare_install_handler(
    State(state): State<UiState>,
    headers: HeaderMap,
) -> std::result::Result<StatusCode, UiError> {
    check_ui_auth(&state, &headers, None)?;
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        tokio::task::spawn_blocking(|| {
            Command::new("winget")
                .args([
                    "install",
                    "--id",
                    "Cloudflare.cloudflared",
                    "-e",
                    "--accept-package-agreements",
                    "--accept-source-agreements",
                ])
                .creation_flags(0x0800_0000)
                .status()
        })
        .await
        .map_err(|_| UiError(StatusCode::INTERNAL_SERVER_ERROR, "Erro ao executar winget".into()))?
        .map_err(|e| UiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        return Ok(StatusCode::OK);
    }
    #[cfg(not(target_os = "windows"))]
    Err(UiError(
        StatusCode::BAD_REQUEST,
        "Instale o pacote cloudflared pelo gerenciador da sua distribuição Linux.".into(),
    ))
}

#[derive(Serialize)]
struct MsgResp {
    message: String,
}

async fn service_install_handler(
    State(state): State<UiState>,
    headers: HeaderMap,
) -> std::result::Result<Json<MsgResp>, UiError> {
    check_ui_auth(&state, &headers, None)?;
    let dir = state.server_state.config_dir.clone();
    tokio::task::spawn_blocking(move || install_autostart(&dir))
        .await
        .map_err(|_| UiError(StatusCode::INTERNAL_SERVER_ERROR, "Erro interno".into()))?
        .map_err(|e| UiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    state
        .server_state
        .push_audit("ok", "Inicialização automática instalada.");
    Ok(Json(MsgResp {
        message: "Inicialização automática no login configurada!".into(),
    }))
}

async fn update_check_handler(
    State(state): State<UiState>,
    headers: HeaderMap,
) -> std::result::Result<Json<UpdateCheckResult>, UiError> {
    check_ui_auth(&state, &headers, None)?;
    let res = check_for_updates()
        .await
        .map_err(|e| UiError(StatusCode::BAD_GATEWAY, e.to_string()))?;
    Ok(Json(res))
}

#[derive(Deserialize)]
struct ApplyUpdateBody {
    download_url: String,
}

async fn update_apply_handler(
    State(state): State<UiState>,
    headers: HeaderMap,
    Json(body): Json<ApplyUpdateBody>,
) -> std::result::Result<Json<MsgResp>, UiError> {
    check_ui_auth(&state, &headers, None)?;
    let url = body.download_url.trim();
    if !url.starts_with("https://github.com/") && !url.starts_with("https://objects.githubusercontent.com/") {
        return Err(UiError(
            StatusCode::BAD_REQUEST,
            "URL de atualização não confiável.".into(),
        ));
    }
    let msg = download_and_install_update(url, state.shutdown_tx.clone())
        .await
        .map_err(|e| UiError(StatusCode::BAD_GATEWAY, e.to_string()))?;
    Ok(Json(MsgResp { message: msg }))
}

async fn shutdown_handler(
    State(state): State<UiState>,
    headers: HeaderMap,
) -> std::result::Result<StatusCode, UiError> {
    check_ui_auth(&state, &headers, None)?;
    state.server_state.cloudflare.stop();
    let _ = state.shutdown_tx.send(true);
    Ok(StatusCode::OK)
}

#[derive(Serialize, Deserialize)]
struct ActiveUiLock {
    url: String,
    port: u16,
    token: String,
}

pub fn write_active_ui_lock(config_dir: &Path, url: &str, port: u16, token: &str) {
    let lock_path = config_dir.join("active_ui.json");
    let data = ActiveUiLock {
        url: url.to_string(),
        port,
        token: token.to_string(),
    };
    if let Ok(json) = serde_json::to_string(&data) {
        let _ = fs::write(&lock_path, json);
        let _ = crate::config::restrict_file_permissions(&lock_path);
    }
}

pub fn remove_active_ui_lock(config_dir: &Path) {
    let _ = fs::remove_file(config_dir.join("active_ui.json"));
}
