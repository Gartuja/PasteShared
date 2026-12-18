use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub server_id: String,
    pub server_name: String,
    pub bind_addr: String,
    #[serde(default)]
    pub public_host: Option<String>,
    #[serde(default)]
    pub pin_hash: Option<String>,
    #[serde(default)]
    pub tls: TlsSettings,
    #[serde(default)]
    pub permissions: PermissionsConfig,
    #[serde(default)]
    pub roots: Vec<SharedRoot>,
    #[serde(default)]
    pub devices: Vec<PairedDevice>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TlsSettings {
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
    #[serde(default)]
    pub cert_sha256: String,
    #[serde(default)]
    pub trust_system_ca: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermissionsConfig {
    #[serde(default)]
    pub allow_upload: bool,
    #[serde(default)]
    pub allow_mkdir: bool,
    #[serde(default)]
    pub allow_rename: bool,
    #[serde(default)]
    pub allow_delete: bool,
    #[serde(default)]
    pub allow_power_commands: bool,
    #[serde(default)]
    pub allow_symlinks: bool,
    #[serde(default = "default_max_upload_bytes")]
    pub max_upload_bytes: u64,
    #[serde(default = "default_max_zip_bytes")]
    pub max_zip_bytes: u64,
    #[serde(default = "default_max_zip_files")]
    pub max_zip_files: usize,
}

fn default_max_upload_bytes() -> u64 {
    500 * 1024 * 1024 // 500 MiB
}

fn default_max_zip_bytes() -> u64 {
    512 * 1024 * 1024 // 512 MiB
}

fn default_max_zip_files() -> usize {
    5_000
}

impl Default for PermissionsConfig {
    fn default() -> Self {
        Self {
            allow_upload: false,
            allow_mkdir: false,
            allow_rename: false,
            allow_delete: false,
            allow_power_commands: false,
            allow_symlinks: false,
            max_upload_bytes: default_max_upload_bytes(),
            max_zip_bytes: default_max_zip_bytes(),
            max_zip_files: default_max_zip_files(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedRoot {
    pub id: String,
    pub name: String,
    pub path: PathBuf,
    #[serde(default)]
    pub read_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairedDevice {
    pub id: String,
    pub name: String,
    pub token_hash: String,
    pub created_at: String,
    #[serde(default)]
    pub last_seen_at: Option<String>,
    #[serde(default)]
    pub revoked: bool,
}

impl AppConfig {
    pub fn new(server_name: String, bind_addr: String, pin_hash: Option<String>) -> Self {
        Self {
            server_id: Uuid::new_v4().to_string(),
            server_name,
            bind_addr,
            public_host: None,
            pin_hash,
            tls: TlsSettings::default(),
            permissions: PermissionsConfig::default(),
            roots: Vec::new(),
            devices: Vec::new(),
        }
    }

    pub fn load(config_dir: &Path) -> Result<Self> {
        let path = config_file_path(config_dir);
        let content = fs::read_to_string(&path)
            .with_context(|| format!("Não foi possível ler a configuração em {}", path.display()))?;
        let cfg: AppConfig = toml::from_str(&content)
            .with_context(|| format!("Configuração TOML inválida em {}", path.display()))?;
        Ok(cfg)
    }

    pub fn save(&self, config_dir: &Path) -> Result<()> {
        fs::create_dir_all(config_dir)
            .with_context(|| format!("Erro ao criar diretório {}", config_dir.display()))?;
        restrict_dir_permissions(config_dir)?;

        let path = config_file_path(config_dir);
        let tmp_path = config_dir.join("config.toml.tmp");
        let serialized = toml::to_string_pretty(self).context("Erro ao serializar config.toml")?;
        fs::write(&tmp_path, serialized)
            .with_context(|| format!("Erro ao gravar {}", tmp_path.display()))?;
        restrict_file_permissions(&tmp_path)?;
        fs::rename(&tmp_path, &path)
            .with_context(|| format!("Erro ao salvar {}", path.display()))?;
        restrict_file_permissions(&path)?;
        Ok(())
    }

    pub fn add_root(&mut self, name: String, path: PathBuf, read_only: bool) -> Result<SharedRoot> {
        if !path.exists() {
            bail!("A pasta não existe: {}", path.display());
        }
        if !path.is_dir() {
            bail!("O caminho informado não é uma pasta: {}", path.display());
        }
        let canonical = crate::fs_jail::canonicalize_clean(&path)?;
        if self.roots.iter().any(|r| r.path == canonical) {
            bail!("Essa pasta já está compartilhada: {}", canonical.display());
        }

        let base_id = slugify(&name);
        let mut id = if base_id.is_empty() {
            "pasta".to_string()
        } else {
            base_id.clone()
        };
        let mut counter = 2usize;
        while self.roots.iter().any(|r| r.id == id) {
            id = format!("{base_id}-{counter}");
            counter += 1;
        }

        let root = SharedRoot {
            id,
            name: name.trim().to_string(),
            path: canonical,
            read_only,
        };
        self.roots.push(root.clone());
        Ok(root)
    }

    pub fn remove_root(&mut self, id_or_name: &str) -> Option<SharedRoot> {
        let pos = self
            .roots
            .iter()
            .position(|r| r.id == id_or_name || r.name.eq_ignore_ascii_case(id_or_name))?;
        Some(self.roots.remove(pos))
    }

    pub fn port(&self) -> u16 {
        self.bind_addr
            .rsplit(':')
            .next()
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(8443)
    }
}

pub fn default_config_dir() -> Result<PathBuf> {
    if let Ok(env_dir) = std::env::var("PASTESHARED_CONFIG_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    let base = dirs::config_dir().context("Não foi possível localizar o diretório de configuração do usuário")?;
    Ok(base.join("pasteshared"))
}

pub fn config_file_path(config_dir: &Path) -> PathBuf {
    config_dir.join("config.toml")
}

pub fn default_cert_paths(config_dir: &Path) -> (PathBuf, PathBuf) {
    let certs = config_dir.join("certs");
    (certs.join("server.crt"), certs.join("server.key"))
}

pub fn default_hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Meu-PC".to_string())
}

pub fn slugify(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_dash = false;
    for ch in input.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    out.trim_matches('-').to_string()
}

pub fn restrict_file_permissions(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o600);
        fs::set_permissions(path, perms)
            .with_context(|| format!("Erro ao definir permissão 0600 em {}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

pub fn restrict_dir_permissions(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o700);
        fs::set_permissions(path, perms)
            .with_context(|| format!("Erro ao definir permissão 0700 em {}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}
