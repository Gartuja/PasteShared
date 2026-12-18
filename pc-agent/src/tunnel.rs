use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Serialize)]
pub struct CloudflareStatus {
    pub installed: bool,
    pub running: bool,
    pub url: Option<String>,
    pub slug: Option<String>,
    pub last_error: Option<String>,
}

struct TunnelInner {
    child: Option<Child>,
    running: bool,
    url: Option<String>,
    last_error: Option<String>,
}

#[derive(Clone)]
pub struct CloudflareTunnelManager {
    inner: Arc<Mutex<TunnelInner>>,
}

impl Default for CloudflareTunnelManager {
    fn default() -> Self {
        Self::new()
    }
}

impl CloudflareTunnelManager {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(TunnelInner {
                child: None,
                running: false,
                url: None,
                last_error: None,
            })),
        }
    }

    pub fn status(&self) -> CloudflareStatus {
        let installed = find_cloudflared_binary().is_some();
        let mut guard = self.inner.lock().expect("tunnel mutex poisoned");
        if let Some(child) = guard.child.as_mut() {
            if let Ok(Some(_)) = child.try_wait() {
                guard.running = false;
                guard.child = None;
                guard.url = None;
            }
        }
        let slug = guard.url.as_deref().and_then(extract_trycloudflare_slug);
        CloudflareStatus {
            installed,
            running: guard.running,
            url: guard.url.clone(),
            slug,
            last_error: guard.last_error.clone(),
        }
    }

    pub fn active_url(&self) -> Option<String> {
        self.status().url
    }

    pub fn start_quick_tunnel(&self, local_port: u16) -> Result<CloudflareStatus> {
        let Some(bin) = find_cloudflared_binary() else {
            bail!("cloudflared não encontrado neste computador.");
        };

        self.stop();

        let target = format!("https://127.0.0.1:{local_port}");
        let mut cmd = Command::new(&bin);
        cmd.args(["tunnel", "--url", &target, "--no-tls-verify", "--no-autoupdate"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd
            .spawn()
            .with_context(|| format!("Falha ao iniciar {}", bin.display()))?;

        let stderr = child.stderr.take();
        let stdout = child.stdout.take();

        {
            let mut guard = self.inner.lock().expect("tunnel mutex poisoned");
            guard.child = Some(child);
            guard.running = true;
            guard.url = None;
            guard.last_error = None;
        }

        if let Some(err_stream) = stderr {
            let inner = self.inner.clone();
            std::thread::spawn(move || {
                let reader = BufReader::new(err_stream);
                for line in reader.lines().map_while(Result::ok) {
                    if let Some(url) = parse_trycloudflare_url(&line) {
                        let mut g = inner.lock().expect("tunnel mutex poisoned");
                        g.url = Some(url);
                        g.last_error = None;
                    } else if line.contains("ERR ") || line.contains("failed") {
                        let mut g = inner.lock().expect("tunnel mutex poisoned");
                        if g.url.is_none() {
                            g.last_error = Some(line.trim().to_string());
                        }
                    }
                }
                let mut g = inner.lock().expect("tunnel mutex poisoned");
                g.running = false;
                g.url = None;
            });
        }

        if let Some(out_stream) = stdout {
            let inner = self.inner.clone();
            std::thread::spawn(move || {
                let reader = BufReader::new(out_stream);
                for line in reader.lines().map_while(Result::ok) {
                    if let Some(url) = parse_trycloudflare_url(&line) {
                        let mut g = inner.lock().expect("tunnel mutex poisoned");
                        g.url = Some(url);
                        g.last_error = None;
                    }
                }
            });
        }

        // Wait briefly (up to ~8s) so caller immediately receives the URL when ready
        for _ in 0..40 {
            let st = self.status();
            if st.url.is_some() || !st.running {
                return Ok(st);
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }

        Ok(self.status())
    }

    pub fn stop(&self) {
        let mut guard = self.inner.lock().expect("tunnel mutex poisoned");
        if let Some(mut child) = guard.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        guard.running = false;
        guard.url = None;
    }
}

impl Drop for CloudflareTunnelManager {
    fn drop(&mut self) {
        if Arc::strong_count(&self.inner) == 1 {
            self.stop();
        }
    }
}

pub fn find_cloudflared_binary() -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = if cfg!(windows) {
        vec![
            PathBuf::from("cloudflared.exe"),
            PathBuf::from(r"C:\Program Files (x86)\cloudflared\cloudflared.exe"),
            PathBuf::from(r"C:\Program Files\cloudflared\cloudflared.exe"),
        ]
    } else {
        vec![
            PathBuf::from("cloudflared"),
            PathBuf::from("/usr/bin/cloudflared"),
            PathBuf::from("/usr/local/bin/cloudflared"),
        ]
    };

    if cfg!(windows) {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            candidates.push(PathBuf::from(local).join(r"Microsoft\WinGet\Links\cloudflared.exe"));
        }
    }

    for p in candidates {
        if p.is_absolute() {
            if p.is_file() {
                return Some(p);
            }
        } else {
            let mut cmd = Command::new(&p);
            cmd.arg("--version");
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                cmd.creation_flags(0x0800_0000);
            }
            if let Ok(out) = cmd.output() {
                if out.status.success() {
                    return Some(p);
                }
            }
        }
    }
    None
}

pub fn parse_trycloudflare_url(line: &str) -> Option<String> {
    for token in line.split_whitespace() {
        let trimmed = token.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != ':' && c != '/' && c != '.' && c != '-');
        if let Some(rest) = trimmed.strip_prefix("https://") {
            let host = rest.trim_end_matches('/');
            if host.ends_with(".trycloudflare.com") && !host.contains('/') {
                return Some(format!("https://{host}"));
            }
        }
    }
    None
}

pub fn extract_trycloudflare_slug(url: &str) -> Option<String> {
    url.trim()
        .strip_prefix("https://")
        .and_then(|s| s.trim_end_matches('/').strip_suffix(".trycloudflare.com"))
        .map(|s| s.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_trycloudflare_url_and_slug() {
        let log_line = "2026-12-17T20:00:00Z INF |  https://happy-blue-cloud-run.trycloudflare.com   |";
        let url = parse_trycloudflare_url(log_line).unwrap();
        assert_eq!(url, "https://happy-blue-cloud-run.trycloudflare.com");
        assert_eq!(
            extract_trycloudflare_slug(&url).unwrap(),
            "happy-blue-cloud-run"
        );
        assert!(parse_trycloudflare_url("https://evil.example.com").is_none());
    }
}
