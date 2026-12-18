use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::path::PathBuf;
use std::process::Command;

#[derive(Debug, Clone, Serialize)]
pub struct DiscoveredEndpoint {
    pub kind: String, // "tailscale" | "lan" | "custom"
    pub label: String,
    pub host: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TailscaleStatus {
    pub installed: bool,
    pub running: bool,
    pub needs_login: bool,
    pub ipv4: Option<Ipv4Addr>,
    pub dns_name: Option<String>,
    pub backend_state: String,
}

#[derive(Debug, Deserialize)]
struct TailscaleJsonStatus {
    #[serde(rename = "BackendState", default)]
    backend_state: String,
    #[serde(rename = "Self")]
    self_node: Option<TailscaleSelfNode>,
}

#[derive(Debug, Deserialize)]
struct TailscaleSelfNode {
    #[serde(rename = "DNSName", default)]
    dns_name: String,
    #[serde(rename = "TailscaleIPs", default)]
    tailscale_ips: Vec<String>,
}

fn silent_command(bin: &std::ffi::OsStr) -> Command {
    let mut cmd = Command::new(bin);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    cmd
}

pub fn find_tailscale_binary() -> Option<PathBuf> {
    let candidates: &[&str] = if cfg!(windows) {
        &[
            "tailscale.exe",
            r"C:\Program Files\Tailscale\tailscale.exe",
            r"C:\Program Files (x86)\Tailscale\tailscale.exe",
        ]
    } else {
        &["tailscale", "/usr/bin/tailscale", "/usr/local/bin/tailscale"]
    };

    for cand in candidates {
        let p = PathBuf::from(cand);
        if p.is_absolute() {
            if p.is_file() {
                return Some(p);
            }
        } else if let Ok(out) = silent_command(p.as_os_str()).arg("version").output() {
            if out.status.success() {
                return Some(p);
            }
        }
    }
    None
}

pub fn query_tailscale_status() -> TailscaleStatus {
    let Some(bin) = find_tailscale_binary() else {
        let fallback_ip = detect_tailscale_ipv4_without_cli();
        return TailscaleStatus {
            installed: fallback_ip.is_some(),
            running: fallback_ip.is_some(),
            needs_login: false,
            ipv4: fallback_ip,
            dns_name: None,
            backend_state: if fallback_ip.is_some() {
                "Running".into()
            } else {
                "NotInstalled".into()
            },
        };
    };

    let Ok(out) = silent_command(bin.as_os_str()).args(["status", "--json"]).output() else {
        return TailscaleStatus {
            installed: true,
            running: false,
            needs_login: false,
            ipv4: detect_tailscale_ipv4_without_cli(),
            dns_name: None,
            backend_state: "Unknown".into(),
        };
    };

    let stdout = String::from_utf8_lossy(&out.stdout);
    if let Ok(parsed) = serde_json::from_str::<TailscaleJsonStatus>(&stdout) {
        let ipv4 = parsed.self_node.as_ref().and_then(|n| {
            n.tailscale_ips
                .iter()
                .filter_map(|s| s.parse::<Ipv4Addr>().ok())
                .find(|ip| is_tailscale_ipv4(*ip))
        });
        let dns_name = parsed
            .self_node
            .as_ref()
            .map(|n| n.dns_name.trim_end_matches('.').to_string())
            .filter(|s| !s.is_empty());
        let running = parsed.backend_state.eq_ignore_ascii_case("Running") && ipv4.is_some();
        let needs_login = parsed.backend_state.eq_ignore_ascii_case("NeedsLogin");
        return TailscaleStatus {
            installed: true,
            running,
            needs_login,
            ipv4: ipv4.or_else(detect_tailscale_ipv4_without_cli),
            dns_name,
            backend_state: parsed.backend_state,
        };
    }

    let ip = detect_tailscale_ipv4();
    TailscaleStatus {
        installed: true,
        running: ip.is_some(),
        needs_login: !out.status.success(),
        ipv4: ip,
        dns_name: None,
        backend_state: if ip.is_some() { "Running" } else { "Stopped" }.into(),
    }
}

pub fn run_tailscale_up() -> Result<TailscaleStatus> {
    let Some(bin) = find_tailscale_binary() else {
        bail!("Tailscale não encontrado neste computador.");
    };
    println!("Iniciando conexão com o Tailscale (se abrir o navegador, faça login na sua conta)...");
    let status = Command::new(&bin)
        .arg("up")
        .status()
        .context("Falha ao executar 'tailscale up'")?;
    if !status.success() {
        bail!("'tailscale up' finalizou sem conectar.");
    }
    Ok(query_tailscale_status())
}

pub fn is_tailscale_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // Tailscale uses CGNAT 100.64.0.0/10 (100.64.0.0 - 100.127.255.255)
    o[0] == 100 && (o[1] & 0b1100_0000) == 64
}

pub fn is_private_lan_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
}

fn udp_probe_local_ip(target: &str) -> Option<IpAddr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect(target).ok()?;
    let addr = socket.local_addr().ok()?;
    if addr.ip().is_loopback() || addr.ip().is_unspecified() {
        return None;
    }
    Some(addr.ip())
}

fn detect_tailscale_ipv4_without_cli() -> Option<Ipv4Addr> {
    if let Some(IpAddr::V4(ip)) = udp_probe_local_ip("100.100.100.100:53") {
        if is_tailscale_ipv4(ip) {
            return Some(ip);
        }
    }
    for ip in scan_os_ipv4_addresses() {
        if is_tailscale_ipv4(ip) {
            return Some(ip);
        }
    }
    None
}

pub fn detect_tailscale_ipv4() -> Option<Ipv4Addr> {
    if let Some(bin) = find_tailscale_binary() {
        if let Ok(out) = silent_command(bin.as_os_str()).args(["ip", "-4"]).output() {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    if let Ok(ip) = line.trim().parse::<Ipv4Addr>() {
                        if is_tailscale_ipv4(ip) {
                            return Some(ip);
                        }
                    }
                }
            }
        }
    }

    detect_tailscale_ipv4_without_cli()
}

pub fn detect_lan_ipv4s() -> Vec<Ipv4Addr> {
    let mut found = Vec::new();
    if let Some(IpAddr::V4(ip)) = udp_probe_local_ip("1.1.1.1:53") {
        if !ip.is_loopback() && !ip.is_link_local() && !is_tailscale_ipv4(ip) {
            found.push(ip);
        }
    }

    for ip in scan_os_ipv4_addresses() {
        if !ip.is_loopback()
            && !ip.is_link_local()
            && !is_tailscale_ipv4(ip)
            && is_private_lan_ipv4(ip)
            && !found.contains(&ip)
        {
            found.push(ip);
        }
    }

    found
}

fn scan_os_ipv4_addresses() -> Vec<Ipv4Addr> {
    let mut ips = Vec::new();

    #[cfg(target_os = "windows")]
    let output = silent_command(std::ffi::OsStr::new("ipconfig")).output();

    #[cfg(not(target_os = "windows"))]
    let output = Command::new("sh")
        .args([
            "-c",
            "ip -o -4 addr show 2>/dev/null || hostname -I 2>/dev/null || ifconfig 2>/dev/null",
        ])
        .output();

    if let Ok(out) = output {
        let text = String::from_utf8_lossy(&out.stdout);
        for token in text.split(|c: char| !(c.is_ascii_digit() || c == '.')) {
            if token.is_empty() || token.matches('.').count() != 3 {
                continue;
            }
            if let Ok(ip) = token.parse::<Ipv4Addr>() {
                if !ip.is_unspecified() && !ip.is_broadcast() && !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
        }
    }

    ips
}

pub fn discover_endpoints_with_tunnel(
    port: u16,
    public_host: Option<&str>,
    cloudflare_url: Option<&str>,
) -> Vec<DiscoveredEndpoint> {
    let mut endpoints = discover_endpoints(port, public_host);
    if let Some(cf) = cloudflare_url.map(str::trim).filter(|s| !s.is_empty()) {
        endpoints.insert(
            0,
            DiscoveredEndpoint {
                kind: "cloudflare".to_string(),
                label: "Túnel Cloudflare (Sem VPN no celular)".to_string(),
                host: cf.trim_start_matches("https://").to_string(),
                url: cf.trim_end_matches('/').to_string(),
            },
        );
    }
    endpoints
}

pub fn discover_endpoints(port: u16, public_host: Option<&str>) -> Vec<DiscoveredEndpoint> {
    let mut endpoints = Vec::new();

    if let Some(ts_ip) = detect_tailscale_ipv4() {
        endpoints.push(DiscoveredEndpoint {
            kind: "tailscale".to_string(),
            label: "Tailscale (Acesso Remoto VPN)".to_string(),
            host: ts_ip.to_string(),
            url: format!("https://{ts_ip}:{port}"),
        });
    }

    if let Some(host) = public_host.map(str::trim).filter(|s| !s.is_empty()) {
        let url = if host.starts_with("https://") {
            host.trim_end_matches('/').to_string()
        } else if host.contains(':') {
            format!("https://{host}")
        } else {
            format!("https://{host}:{port}")
        };
        endpoints.push(DiscoveredEndpoint {
            kind: "custom".to_string(),
            label: "Host Público / DDNS".to_string(),
            host: host.to_string(),
            url,
        });
    }

    for lan_ip in detect_lan_ipv4s() {
        endpoints.push(DiscoveredEndpoint {
            kind: "lan".to_string(),
            label: "Rede Local (Wi-Fi)".to_string(),
            host: lan_ip.to_string(),
            url: format!("https://{lan_ip}:{port}"),
        });
    }

    endpoints
}
