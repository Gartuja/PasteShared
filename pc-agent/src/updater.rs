use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::process::Command;
use tokio::sync::watch;

pub const GITHUB_LATEST_RELEASE_URL: &str =
    "https://api.github.com/repos/Gartuja/DockShared/releases/latest";

#[derive(Debug, Clone, Serialize)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_url: String,
    pub notes: String,
    pub download_url: Option<String>,
    pub asset_name: Option<String>,
    pub asset_size: u64,
}

#[derive(Debug, Deserialize)]
struct GitHubRelease {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    assets: Vec<GitHubAsset>,
}

#[derive(Debug, Deserialize)]
struct GitHubAsset {
    name: String,
    size: u64,
    browser_download_url: String,
}

pub fn parse_semver_tuple(raw: &str) -> Option<(u64, u64, u64)> {
    let clean = raw
        .trim()
        .trim_start_matches(['v', 'V'])
        .split(['-', '+'])
        .next()?;
    let mut parts = clean.split('.');
    let maj = parts.next()?.parse::<u64>().ok()?;
    let min = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    Some((maj, min, patch))
}

pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver_tuple(current), parse_semver_tuple(latest)) {
        (Some(c), Some(l)) => l > c,
        _ => latest.trim_start_matches(['v', 'V']) != current.trim_start_matches(['v', 'V']),
    }
}

pub async fn check_for_updates() -> Result<UpdateCheckResult> {
    let current = env!("CARGO_PKG_VERSION").to_string();
    let client = reqwest::Client::builder()
        .user_agent(format!("PasteShared/{current}"))
        .timeout(std::time::Duration::from_secs(15))
        .build()?;

    let resp = client
        .get(GITHUB_LATEST_RELEASE_URL)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .context("Não foi possível consultar o GitHub Releases")?;

    if resp.status().as_u16() == 404 {
        return Ok(UpdateCheckResult {
            current_version: current.clone(),
            latest_version: current,
            update_available: false,
            release_url: "https://github.com/Gartuja/DockShared/releases".to_string(),
            notes: "Nenhuma release publicada ainda no repositório.".to_string(),
            download_url: None,
            asset_name: None,
            asset_size: 0,
        });
    }

    if !resp.status().is_success() {
        bail!("GitHub retornou HTTP {}", resp.status());
    }

    let rel: GitHubRelease = resp.json().await.context("Resposta inválida do GitHub")?;
    let latest_clean = rel.tag_name.trim_start_matches(['v', 'V']).to_string();
    let update_available = is_newer_version(&current, &latest_clean);

    let asset = select_platform_asset(&rel.assets);
    Ok(UpdateCheckResult {
        current_version: current,
        latest_version: latest_clean,
        update_available,
        release_url: rel.html_url,
        notes: rel.body.unwrap_or_default(),
        download_url: asset.map(|a| a.browser_download_url.clone()),
        asset_name: asset.map(|a| a.name.clone()),
        asset_size: asset.map(|a| a.size).unwrap_or(0),
    })
}

fn select_platform_asset(assets: &[GitHubAsset]) -> Option<&GitHubAsset> {
    if cfg!(windows) {
        assets
            .iter()
            .find(|a| a.name.eq_ignore_ascii_case("pasteshared.exe"))
            .or_else(|| {
                assets
                    .iter()
                    .find(|a| a.name.to_ascii_lowercase().ends_with(".exe"))
            })
    } else {
        assets
            .iter()
            .find(|a| a.name.eq_ignore_ascii_case("pasteshared"))
            .or_else(|| {
                assets.iter().find(|a| {
                    let low = a.name.to_ascii_lowercase();
                    low.contains("linux") && !low.ends_with(".apk") && !low.ends_with(".exe")
                })
            })
    }
}

pub async fn download_and_install_update(
    download_url: &str,
    shutdown_tx: watch::Sender<bool>,
) -> Result<String> {
    let current = env!("CARGO_PKG_VERSION");
    let client = reqwest::Client::builder()
        .user_agent(format!("PasteShared/{current}"))
        .timeout(std::time::Duration::from_secs(120))
        .build()?;

    let resp = client
        .get(download_url)
        .send()
        .await
        .context("Erro ao baixar atualização")?;

    if !resp.status().is_success() {
        bail!("Falha no download da atualização (HTTP {})", resp.status());
    }

    let bytes = resp.bytes().await.context("Erro ao ler bytes da atualização")?;
    if bytes.len() < 100 * 1024 {
        bail!("Arquivo baixado é inválido ou muito pequeno.");
    }

    #[cfg(windows)]
    if !bytes.starts_with(b"MZ") {
        bail!("Arquivo baixado não é um executável Windows válido.");
    }

    #[cfg(unix)]
    if !bytes.starts_with(b"\x7fELF") {
        bail!("Arquivo baixado não é um executável Linux válido.");
    }

    let current_exe = std::env::current_exe().context("Não foi possível localizar o executável atual")?;

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let staged = std::env::temp_dir().join("pasteshared_update_new.exe");
        fs::write(&staged, &bytes)?;

        let script = std::env::temp_dir().join("pasteshared_apply_update.cmd");
        let cmd_body = format!(
            "@echo off\r\n\
             ping -n 3 127.0.0.1 >nul\r\n\
             move /Y \"{}\" \"{}\" >nul\r\n\
             start \"\" \"{}\"\r\n\
             del \"%~f0\"\r\n",
            staged.display(),
            current_exe.display(),
            current_exe.display()
        );
        fs::write(&script, cmd_body)?;

        Command::new("cmd")
            .args(["/C", script.to_str().unwrap_or_default()])
            .creation_flags(0x0800_0000)
            .spawn()
            .context("Falha ao iniciar aplicador de atualização")?;

        let _ = shutdown_tx.send(true);
        return Ok("Atualização baixada! Reiniciando o PasteShared...".to_string());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let parent = current_exe
            .parent()
            .context("Diretório do executável inválido")?;
        let staged = parent.join(".pasteshared_update.tmp");
        fs::write(&staged, &bytes)?;
        fs::set_permissions(&staged, fs::Permissions::from_mode(0o755))?;
        let backup = parent.join(".pasteshared_old.bak");
        let _ = fs::remove_file(&backup);
        let _ = fs::rename(&current_exe, &backup);
        fs::rename(&staged, &current_exe)?;
        let _ = Command::new(&current_exe).spawn();
        let _ = shutdown_tx.send(true);
        Ok("Atualização aplicada! Reiniciando o PasteShared...".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_comparison_works() {
        assert!(is_newer_version("0.2.0", "v0.2.1"));
        assert!(is_newer_version("0.2.0", "1.0.0"));
        assert!(!is_newer_version("0.2.0", "0.2.0"));
        assert!(!is_newer_version("0.3.0", "v0.2.9"));
    }
}
