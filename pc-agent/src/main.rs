#![cfg_attr(all(target_os = "windows", not(test)), windows_subsystem = "windows")]

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use clap::{Args, Parser, Subcommand};
use serde::Serialize;
use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tracing_subscriber::EnvFilter;

use pasteshared::config::{
    config_file_path, default_cert_paths, default_config_dir, default_hostname, AppConfig,
};
use pasteshared::net::{
    detect_lan_ipv4s, detect_tailscale_ipv4, discover_endpoints, query_tailscale_status,
    run_tailscale_up,
};
use pasteshared::security::{hash_pin, render_terminal_qr, PairingManager};
use pasteshared::server::{run_https_server, ServerState};
use pasteshared::service::{install_autostart, uninstall_autostart};
use pasteshared::tls::ensure_or_load_tls;
use pasteshared::tray::{notify_existing_instance, run_native_desktop_app};
use pasteshared::tunnel::CloudflareTunnelManager;
use pasteshared::ui_server::{remove_active_ui_lock, start_ui_server, write_active_ui_lock};

#[derive(Parser)]
#[command(
    name = "pasteshared",
    version,
    about = "PasteShared — Acesso remoto leve e seguro às pastas do computador (Windows e Linux)"
)]
struct Cli {
    /// Diretório de configuração (padrão: %APPDATA%/pasteshared ou ~/.config/pasteshared)
    #[arg(long, global = true)]
    config_dir: Option<PathBuf>,

    /// Executa em modo texto no terminal sem abrir janela gráfica
    #[arg(long, global = true)]
    cli: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Abre a janela nativa do PasteShared
    Gui,
    /// Configuração inicial guiada (ou por flags)
    Init(InitArgs),
    /// Inicia o servidor HTTPS (modo serviço/segundo plano)
    Start(StartArgs),
    /// Gera código curto de conexão + QR Code válidos por 10 min
    Pair(PairArgs),
    /// Gerencia pastas compartilhadas
    Roots {
        #[command(subcommand)]
        action: RootsAction,
    },
    /// Gerencia dispositivos Android pareados
    Devices {
        #[command(subcommand)]
        action: DevicesAction,
    },
    /// Altera permissões e configurações de rede/segurança
    Config(ConfigArgs),
    /// Instala ou remove inicialização automática (Windows/Linux)
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
    /// Mostra o status, Tailscale, IPs detectados e configuração atual
    Status,
}

#[derive(Args)]
struct InitArgs {
    #[arg(long)]
    name: Option<String>,
    #[arg(long, default_value = "0.0.0.0:8443")]
    bind: String,
    #[arg(long)]
    public_host: Option<String>,
    #[arg(long)]
    pin: Option<String>,
    #[arg(long)]
    no_pin: bool,
    #[arg(long = "root")]
    roots: Vec<PathBuf>,
    #[arg(long)]
    allow_upload: Option<bool>,
    #[arg(long)]
    allow_power: Option<bool>,
    #[arg(long)]
    force: bool,
}

#[derive(Args)]
struct StartArgs {
    /// Exibe automaticamente um código e QR Code de pareamento ao iniciar
    #[arg(long)]
    pair: bool,
    /// Sobrescreve o endereço de escuta (ex: 100.x.y.z:8443)
    #[arg(long)]
    bind: Option<String>,
}

#[derive(Args)]
struct PairArgs {
    /// Validade do código de pareamento em minutos
    #[arg(long, default_value_t = 10)]
    ttl_minutes: u64,
}

#[derive(Subcommand)]
enum RootsAction {
    /// Adiciona uma pasta compartilhada
    Add {
        name: String,
        path: PathBuf,
        #[arg(long)]
        read_only: bool,
    },
    /// Lista pastas compartilhadas
    List,
    /// Remove uma pasta pelo ID ou nome
    Remove { id_or_name: String },
}

#[derive(Subcommand)]
enum DevicesAction {
    /// Lista dispositivos pareados
    List,
    /// Revoga o acesso de um dispositivo (ex: celular perdido)
    Revoke { id_or_name: String },
    /// Reativa um dispositivo revogado
    Unrevoke { id_or_name: String },
}

#[derive(Args)]
struct ConfigArgs {
    #[arg(long)]
    allow_upload: Option<bool>,
    #[arg(long)]
    allow_mkdir: Option<bool>,
    #[arg(long)]
    allow_rename: Option<bool>,
    #[arg(long)]
    allow_delete: Option<bool>,
    #[arg(long)]
    allow_power: Option<bool>,
    #[arg(long)]
    allow_symlinks: Option<bool>,
    #[arg(long)]
    bind: Option<String>,
    #[arg(long)]
    public_host: Option<String>,
    #[arg(long)]
    clear_public_host: bool,
    #[arg(long)]
    max_upload_mb: Option<u64>,
    #[arg(long)]
    change_pin: bool,
    #[arg(long)]
    disable_pin: bool,
    #[arg(long)]
    regen_cert: bool,
}

#[derive(Subcommand)]
enum ServiceAction {
    /// Instala inicialização automática no login (systemd no Linux, Agendador no Windows)
    Install,
    /// Remove inicialização automática
    Uninstall,
}

#[derive(Serialize)]
struct PairingPayload {
    v: u8,
    id: String,
    name: String,
    fp: String,
    code: String,
    ep: Vec<String>,
}

fn attach_parent_console_if_cli() {
    #[cfg(windows)]
    {
        if std::env::args_os().len() > 1 {
            #[link(name = "kernel32")]
            extern "system" {
                fn AttachConsole(dw_process_id: u32) -> i32;
            }
            unsafe {
                AttachConsole(u32::MAX); // ATTACH_PARENT_PROCESS
            }
        }
    }
}

fn main() -> Result<()> {
    attach_parent_console_if_cli();

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();

    let cli = Cli::parse();
    let config_dir = match cli.config_dir {
        Some(dir) => dir,
        None => default_config_dir()?,
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    match cli.command {
        None => {
            if cli.cli {
                rt.block_on(cmd_quick_launch(&config_dir))
            } else {
                cmd_gui_launch(&rt, &config_dir)
            }
        }
        Some(Commands::Gui) => cmd_gui_launch(&rt, &config_dir),
        Some(Commands::Init(args)) => cmd_init(&config_dir, args),
        Some(Commands::Start(args)) => rt.block_on(cmd_start(&config_dir, args)),
        Some(Commands::Pair(args)) => cmd_pair(&config_dir, args),
        Some(Commands::Roots { action }) => cmd_roots(&config_dir, action),
        Some(Commands::Devices { action }) => cmd_devices(&config_dir, action),
        Some(Commands::Config(args)) => cmd_config(&config_dir, args),
        Some(Commands::Service { action }) => match action {
            ServiceAction::Install => install_autostart(&config_dir),
            ServiceAction::Uninstall => uninstall_autostart(&config_dir),
        },
        Some(Commands::Status) => cmd_status(&config_dir),
    }
}

fn prompt_line(label: &str, default: Option<&str>) -> Result<String> {
    if let Some(def) = default {
        print!("{label} [{def}]: ");
    } else {
        print!("{label}: ");
    }
    io::stdout().flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    let trimmed = input.trim();
    if trimmed.is_empty() {
        Ok(default.unwrap_or("").to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

fn prompt_yes_no(label: &str, default_yes: bool) -> Result<bool> {
    let hint = if default_yes { "S/n" } else { "s/N" };
    let ans = prompt_line(&format!("{label} ({hint})"), None)?;
    if ans.is_empty() {
        return Ok(default_yes);
    }
    Ok(matches!(
        ans.to_lowercase().as_str(),
        "s" | "sim" | "y" | "yes"
    ))
}

fn prompt_optional_pin() -> Result<Option<String>> {
    println!("PIN adicional (opcional): aperte ENTER para conectar usando APENAS o código único,");
    println!("ou digite uma senha/PIN (mín. 6 caracteres) para exigir 2 fatores no pareamento.");
    loop {
        let p1 = rpassword::prompt_password("PIN extra (ENTER = sem PIN extra): ")?;
        if p1.is_empty() {
            return Ok(None);
        }
        if p1.chars().count() < 6 {
            println!("Muito curto! Use pelo menos 6 caracteres ou aperte ENTER para pular.");
            continue;
        }
        let p2 = rpassword::prompt_password("Confirme o PIN extra: ")?;
        if p1 != p2 {
            println!("Os valores não coincidem. Tente novamente.");
            continue;
        }
        return Ok(Some(p1));
    }
}

fn prompt_new_pin() -> Result<String> {
    loop {
        let p1 = rpassword::prompt_password("Defina um PIN/senha de acesso (mín. 6 caracteres): ")?;
        if p1.chars().count() < 6 {
            println!("Muito curto! Use pelo menos 6 caracteres.");
            continue;
        }
        let p2 = rpassword::prompt_password("Confirme o PIN/senha: ")?;
        if p1 != p2 {
            println!("Os valores não coincidem. Tente novamente.");
            continue;
        }
        return Ok(p1);
    }
}

fn resolve_cert_paths(config_dir: &Path, cfg: &AppConfig) -> (PathBuf, PathBuf) {
    let (def_cert, def_key) = default_cert_paths(config_dir);
    (
        cfg.tls.cert_path.clone().unwrap_or(def_cert),
        cfg.tls.key_path.clone().unwrap_or(def_key),
    )
}

fn silent_default_init(config_dir: &Path) -> Result<AppConfig> {
    let server_name = default_hostname();
    let mut cfg = AppConfig::new(server_name, "0.0.0.0:8443".into(), None);

    if let Some(d) = dirs::document_dir().filter(|p| p.is_dir()) {
        let _ = cfg.add_root("Documentos".to_string(), d, false);
    }
    if let Some(d) = dirs::download_dir().filter(|p| p.is_dir()) {
        let _ = cfg.add_root("Downloads".to_string(), d, false);
    }
    if cfg.roots.is_empty() {
        if let Some(d) = dirs::home_dir().filter(|p| p.is_dir()) {
            let _ = cfg.add_root("Inicio".to_string(), d, false);
        }
    }

    let (cert_path, key_path) = resolve_cert_paths(config_dir, &cfg);
    let tls = ensure_or_load_tls(
        &cert_path,
        &key_path,
        &cfg.server_name,
        cfg.public_host.as_deref(),
        true,
    )?;
    cfg.tls.cert_sha256 = tls.cert_sha256;
    cfg.save(config_dir)?;
    Ok(cfg)
}

fn cmd_gui_launch(rt: &tokio::runtime::Runtime, config_dir: &Path) -> Result<()> {
    if notify_existing_instance(config_dir) {
        return Ok(());
    }

    let cfg_path = config_file_path(config_dir);
    let mut cfg = if cfg_path.exists() {
        AppConfig::load(config_dir)?
    } else {
        silent_default_init(config_dir)?
    };

    let (cert_path, key_path) = resolve_cert_paths(config_dir, &cfg);
    let tls = ensure_or_load_tls(
        &cert_path,
        &key_path,
        &cfg.server_name,
        cfg.public_host.as_deref(),
        false,
    )?;
    if cfg.tls.cert_sha256 != tls.cert_sha256 {
        cfg.tls.cert_sha256 = tls.cert_sha256.clone();
        cfg.save(config_dir)?;
    }

    let bind_addr: SocketAddr = cfg
        .bind_addr
        .parse()
        .with_context(|| format!("Endereço bind inválido: {}", cfg.bind_addr))?;

    let pairing = Arc::new(PairingManager::new(Some(config_dir.to_path_buf())));
    let cloudflare = CloudflareTunnelManager::new();
    let state = ServerState::with_tunnel(
        config_dir.to_path_buf(),
        cfg,
        pairing,
        tls.cert_sha256_bytes,
        cloudflare.clone(),
    );
    state.push_audit("ok", "Servidor PasteShared iniciado.");

    let (shutdown_tx, _) = tokio::sync::watch::channel(false);
    let (show_tx, show_rx) = mpsc::unbounded_channel();

    let _guard = rt.enter();
    let (ui_port, ui_token, ui_url) = rt.block_on(start_ui_server(
        state.clone(),
        shutdown_tx.clone(),
        Some(show_tx),
    ))?;
    write_active_ui_lock(config_dir, &ui_url, ui_port, &ui_token);

    let https_shutdown_rx = shutdown_tx.subscribe();
    let https_handle = rt.spawn(async move {
        if let Err(e) =
            run_https_server(state, tls.server_config, bind_addr, Some(https_shutdown_rx)).await
        {
            tracing::error!("Erro no servidor HTTPS: {e}");
        }
    });

    let res = run_native_desktop_app(
        ui_url,
        config_dir.to_path_buf(),
        shutdown_tx.clone(),
        show_rx,
    );

    let _ = shutdown_tx.send(true);
    cloudflare.stop();
    remove_active_ui_lock(config_dir);
    let _ = rt.block_on(https_handle);
    res
}

fn ensure_tailscale_guided(allow_install_prompt: bool) {
    let st = query_tailscale_status();
    if st.running {
        if let Some(ip) = st.ipv4 {
            println!("Tailscale: CONECTADO ({ip})");
        }
        return;
    }

    if st.installed {
        println!("\n[Tailscale detectado, estado: {}]", st.backend_state);
        if prompt_yes_no("Deseja conectar/entrar no Tailscale agora?", true).unwrap_or(false) {
            let _ = run_tailscale_up();
        }
        return;
    }

    if allow_install_prompt {
        #[cfg(target_os = "windows")]
        if prompt_yes_no("Tailscale não encontrado. Instalar via winget agora?", false)
            .unwrap_or(false)
        {
            let _ = Command::new("winget")
                .args([
                    "install",
                    "--id",
                    "Tailscale.Tailscale",
                    "-e",
                    "--accept-package-agreements",
                    "--accept-source-agreements",
                ])
                .status();
        }
    }
}

async fn cmd_quick_launch(config_dir: &Path) -> Result<()> {
    let cfg_path = config_file_path(config_dir);
    let mut cfg = if cfg_path.exists() {
        AppConfig::load(config_dir)?
    } else {
        silent_default_init(config_dir)?
    };
    ensure_tailscale_guided(false);

    let (cert_path, key_path) = resolve_cert_paths(config_dir, &cfg);
    let tls = ensure_or_load_tls(
        &cert_path,
        &key_path,
        &cfg.server_name,
        cfg.public_host.as_deref(),
        false,
    )?;
    if cfg.tls.cert_sha256 != tls.cert_sha256 {
        cfg.tls.cert_sha256 = tls.cert_sha256.clone();
        cfg.save(config_dir)?;
    }

    let bind_addr: SocketAddr = cfg
        .bind_addr
        .parse()
        .with_context(|| format!("Endereço bind inválido: {}", cfg.bind_addr))?;

    let pairing = Arc::new(PairingManager::new(Some(config_dir.to_path_buf())));
    let state = ServerState::new(
        config_dir.to_path_buf(),
        cfg.clone(),
        pairing.clone(),
        tls.cert_sha256_bytes,
    );

    print_server_banner(&cfg, &tls.cert_sha256, bind_addr);
    let _ = issue_and_print_pairing(&cfg, &pairing, Duration::from_secs(600));
    run_https_server(state, tls.server_config, bind_addr, None).await
}

fn cmd_init(config_dir: &Path, args: InitArgs) -> Result<()> {
    let cfg_path = config_file_path(config_dir);
    if cfg_path.exists() && !args.force {
        bail!(
            "Já existe configuração em {}. Use --force para recriar ou 'pasteshared config' / 'pasteshared roots'.",
            cfg_path.display()
        );
    }

    println!("=== Configuração Inicial do PasteShared ===");
    let interactive = args.pin.is_none() && !args.no_pin;

    let server_name = match args.name {
        Some(n) => n,
        None => {
            let def = default_hostname();
            if interactive {
                prompt_line("Nome deste computador no app Android", Some(&def))?
            } else {
                def
            }
        }
    };

    let pin_hash = if args.no_pin {
        None
    } else if let Some(p) = args.pin {
        Some(hash_pin(&p)?)
    } else {
        prompt_optional_pin()?.map(|p| hash_pin(&p)).transpose()?
    };

    let mut cfg = AppConfig::new(server_name, args.bind, pin_hash);
    cfg.public_host = args.public_host;

    if !args.roots.is_empty() {
        for p in args.roots {
            let name = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("Pasta")
                .to_string();
            let added = cfg.add_root(name, p, false)?;
            println!(
                "Pasta adicionada: [{}] {} -> {}",
                added.id,
                added.name,
                added.path.display()
            );
        }
    } else if interactive {
        let candidates = [
            ("Documentos", dirs::document_dir()),
            ("Downloads", dirs::download_dir()),
            ("Imagens", dirs::picture_dir()),
        ];
        for (label, maybe_dir) in candidates {
            if let Some(dir) = maybe_dir {
                if dir.is_dir()
                    && prompt_yes_no(
                        &format!("Compartilhar '{label}' ({})?", dir.display()),
                        label == "Documentos" || label == "Downloads",
                    )?
                {
                    let _ = cfg.add_root(label.to_string(), dir, false);
                }
            }
        }
    }

    cfg.permissions.allow_upload = args.allow_upload.unwrap_or(false);
    cfg.permissions.allow_power_commands = args.allow_power.unwrap_or(false);

    let (cert_path, key_path) = resolve_cert_paths(config_dir, &cfg);
    let tls = ensure_or_load_tls(
        &cert_path,
        &key_path,
        &cfg.server_name,
        cfg.public_host.as_deref(),
        true,
    )?;
    cfg.tls.cert_sha256 = tls.cert_sha256.clone();
    cfg.save(config_dir)?;

    println!("\nConfiguração salva em: {}", cfg_path.display());
    print_endpoints(&cfg);
    Ok(())
}

async fn cmd_start(config_dir: &Path, args: StartArgs) -> Result<()> {
    let mut cfg = if config_file_path(config_dir).exists() {
        AppConfig::load(config_dir)?
    } else {
        silent_default_init(config_dir)?
    };

    if let Some(bind_override) = args.bind {
        cfg.bind_addr = bind_override;
    }

    let (cert_path, key_path) = resolve_cert_paths(config_dir, &cfg);
    let tls = ensure_or_load_tls(
        &cert_path,
        &key_path,
        &cfg.server_name,
        cfg.public_host.as_deref(),
        false,
    )?;

    if cfg.tls.cert_sha256 != tls.cert_sha256 {
        cfg.tls.cert_sha256 = tls.cert_sha256.clone();
        cfg.save(config_dir)?;
    }

    let bind_addr: SocketAddr = cfg
        .bind_addr
        .parse()
        .with_context(|| format!("Endereço bind inválido: {}", cfg.bind_addr))?;

    print_server_banner(&cfg, &tls.cert_sha256, bind_addr);

    let pairing = Arc::new(PairingManager::new(Some(config_dir.to_path_buf())));
    let active_devices = cfg.devices.iter().filter(|d| !d.revoked).count();
    if args.pair || active_devices == 0 {
        let _ = issue_and_print_pairing(&cfg, &pairing, Duration::from_secs(600));
    }

    let state = ServerState::new(config_dir.to_path_buf(), cfg, pairing, tls.cert_sha256_bytes);
    run_https_server(state, tls.server_config, bind_addr, None).await
}

fn print_server_banner(cfg: &AppConfig, cert_sha256: &str, bind_addr: SocketAddr) {
    println!("====================================================");
    println!("  PasteShared Server - {}", cfg.server_name);
    println!("  Escutando TLS em: https://{bind_addr}");
    println!("  Certificado SHA-256: {cert_sha256}");
    println!(
        "  Permissões: Download=Sim | Upload={} | Energia={} | Mkdir={} | Excluir={}",
        yes_no_pt(cfg.permissions.allow_upload),
        yes_no_pt(cfg.permissions.allow_power_commands),
        yes_no_pt(cfg.permissions.allow_mkdir),
        yes_no_pt(cfg.permissions.allow_delete),
    );
    print_endpoints(cfg);
    println!("====================================================");
}

fn cmd_pair(config_dir: &Path, args: PairArgs) -> Result<()> {
    let mut cfg = AppConfig::load(config_dir)
        .with_context(|| "Configuração não encontrada. Abra o PasteShared ou execute 'pasteshared init'.")?;
    let (cert_path, key_path) = resolve_cert_paths(config_dir, &cfg);
    let tls = ensure_or_load_tls(
        &cert_path,
        &key_path,
        &cfg.server_name,
        cfg.public_host.as_deref(),
        false,
    )?;
    if cfg.tls.cert_sha256 != tls.cert_sha256 {
        cfg.tls.cert_sha256 = tls.cert_sha256.clone();
        cfg.save(config_dir)?;
    }

    let pairing = PairingManager::new(Some(config_dir.to_path_buf()));
    let ttl = Duration::from_secs(args.ttl_minutes.max(1) * 60);
    issue_and_print_pairing(&cfg, &pairing, ttl)?;
    Ok(())
}

fn pick_preferred_ipv4() -> Option<(Ipv4Addr, bool)> {
    if let Some(ts) = detect_tailscale_ipv4() {
        return Some((ts, true));
    }
    if let Some(lan) = detect_lan_ipv4s().into_iter().next() {
        return Some((lan, false));
    }
    None
}

fn issue_and_print_pairing(
    cfg: &AppConfig,
    pairing: &PairingManager,
    ttl: Duration,
) -> Result<()> {
    let preferred = pick_preferred_ipv4();
    let ticket = pairing.issue_ticket_for_endpoint(ttl, preferred.map(|(ip, _)| ip), cfg.port())?;
    let endpoints: Vec<String> = discover_endpoints(cfg.port(), cfg.public_host.as_deref())
        .into_iter()
        .map(|e| e.url)
        .collect();

    println!("\n+------------------------------------------------------+");
    if let Some(ref link_code) = ticket.link_code {
        let mode_label = match preferred {
            Some((_, true)) => "Tailscale (qualquer internet)",
            _ => "Wi-Fi Local",
        };
        println!("|  DIGITE ESTE CODIGO NO APP ANDROID ({mode_label}):");
        println!("|  >>>  {link_code}  <<<");
    }
    println!("|  Validade: {} min | Uso único | Criptografia TLS+HMAC", ttl.as_secs() / 60);
    println!("+------------------------------------------------------+");

    let payload = PairingPayload {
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

    if let Ok(qr) = render_terminal_qr(&uri) {
        println!("\n{qr}");
    }
    println!("Código alternativo: {}", ticket.code);
    println!("URI: {uri}\n");
    Ok(())
}

fn cmd_roots(config_dir: &Path, action: RootsAction) -> Result<()> {
    let mut cfg = AppConfig::load(config_dir)?;
    match action {
        RootsAction::Add {
            name,
            path,
            read_only,
        } => {
            let added = cfg.add_root(name, path, read_only)?;
            cfg.save(config_dir)?;
            println!(
                "Pasta adicionada: [{}] {} -> {}",
                added.id,
                added.name,
                added.path.display()
            );
        }
        RootsAction::List => {
            for r in &cfg.roots {
                println!(
                    "[{}] {} -> {}{}",
                    r.id,
                    r.name,
                    r.path.display(),
                    if r.read_only { " [somente leitura]" } else { "" }
                );
            }
        }
        RootsAction::Remove { id_or_name } => {
            if let Some(removed) = cfg.remove_root(&id_or_name) {
                cfg.save(config_dir)?;
                println!("Pasta removida: [{}] {}", removed.id, removed.name);
            } else {
                bail!("Pasta '{id_or_name}' não encontrada.");
            }
        }
    }
    Ok(())
}

fn cmd_devices(config_dir: &Path, action: DevicesAction) -> Result<()> {
    let mut cfg = AppConfig::load(config_dir)?;
    match action {
        DevicesAction::List => {
            for d in &cfg.devices {
                println!(
                    "[{}] {} | status={}",
                    d.id,
                    d.name,
                    if d.revoked { "REVOGADO" } else { "ATIVO" }
                );
            }
        }
        DevicesAction::Revoke { id_or_name } => {
            for d in &mut cfg.devices {
                if d.id == id_or_name || d.name.eq_ignore_ascii_case(&id_or_name) {
                    d.revoked = true;
                }
            }
            cfg.save(config_dir)?;
        }
        DevicesAction::Unrevoke { id_or_name } => {
            for d in &mut cfg.devices {
                if d.id == id_or_name || d.name.eq_ignore_ascii_case(&id_or_name) {
                    d.revoked = false;
                }
            }
            cfg.save(config_dir)?;
        }
    }
    Ok(())
}

fn cmd_config(config_dir: &Path, args: ConfigArgs) -> Result<()> {
    let mut cfg = AppConfig::load(config_dir)?;
    if let Some(v) = args.allow_upload {
        cfg.permissions.allow_upload = v;
    }
    if let Some(v) = args.allow_mkdir {
        cfg.permissions.allow_mkdir = v;
    }
    if let Some(v) = args.allow_rename {
        cfg.permissions.allow_rename = v;
    }
    if let Some(v) = args.allow_delete {
        cfg.permissions.allow_delete = v;
    }
    if let Some(v) = args.allow_power {
        cfg.permissions.allow_power_commands = v;
    }
    if let Some(v) = args.allow_symlinks {
        cfg.permissions.allow_symlinks = v;
    }
    if let Some(bind) = args.bind {
        let _: SocketAddr = bind.parse().context("Endereço bind inválido")?;
        cfg.bind_addr = bind;
    }
    if args.clear_public_host {
        cfg.public_host = None;
    } else if let Some(host) = args.public_host {
        cfg.public_host = Some(host);
    }
    if let Some(mb) = args.max_upload_mb {
        cfg.permissions.max_upload_bytes = mb.saturating_mul(1024 * 1024);
    }
    if args.disable_pin {
        cfg.pin_hash = None;
    } else if args.change_pin {
        let new_pin = prompt_new_pin()?;
        cfg.pin_hash = Some(hash_pin(&new_pin)?);
    }
    if args.regen_cert {
        let (cert_path, key_path) = resolve_cert_paths(config_dir, &cfg);
        let tls = ensure_or_load_tls(
            &cert_path,
            &key_path,
            &cfg.server_name,
            cfg.public_host.as_deref(),
            true,
        )?;
        cfg.tls.cert_sha256 = tls.cert_sha256;
    }

    cfg.save(config_dir)?;
    println!("Configuração atualizada em {}", config_file_path(config_dir).display());
    Ok(())
}

fn cmd_status(config_dir: &Path) -> Result<()> {
    let cfg = AppConfig::load(config_dir)?;
    let ts = query_tailscale_status();
    println!("Servidor: {} ({})", cfg.server_name, cfg.server_id);
    println!("Config: {}", config_file_path(config_dir).display());
    println!("Bind: {}", cfg.bind_addr);
    println!(
        "Tailscale: ativo={} | IP={}",
        yes_no_pt(ts.running),
        ts.ipv4.map(|ip| ip.to_string()).unwrap_or_else(|| "-".into())
    );
    println!(
        "Permissões: Upload={} | Energia={} | Mkdir={} | Renomear={} | Excluir={}",
        yes_no_pt(cfg.permissions.allow_upload),
        yes_no_pt(cfg.permissions.allow_power_commands),
        yes_no_pt(cfg.permissions.allow_mkdir),
        yes_no_pt(cfg.permissions.allow_rename),
        yes_no_pt(cfg.permissions.allow_delete),
    );
    print_endpoints(&cfg);
    Ok(())
}

fn print_endpoints(cfg: &AppConfig) {
    let endpoints = discover_endpoints(cfg.port(), cfg.public_host.as_deref());
    for ep in endpoints {
        println!("  * [{}] {}: {}", ep.kind, ep.label, ep.url);
    }
}

fn yes_no_pt(v: bool) -> &'static str {
    if v { "Sim" } else { "Não" }
}
