use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rcgen::{CertificateParams, DnType, KeyPair, SanType};
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use crate::config::{restrict_dir_permissions, restrict_file_permissions};
use crate::net::{detect_lan_ipv4s, detect_tailscale_ipv4};
use crate::security::format_sha256_colon;

pub struct LoadedTls {
    pub server_config: Arc<ServerConfig>,
    pub cert_sha256: String,
    pub cert_sha256_bytes: [u8; 32],
}

pub fn ensure_or_load_tls(
    cert_path: &Path,
    key_path: &Path,
    server_name: &str,
    public_host: Option<&str>,
    regenerate: bool,
) -> Result<LoadedTls> {
    if regenerate || !cert_path.exists() || !key_path.exists() {
        generate_self_signed_cert(cert_path, key_path, server_name, public_host)?;
    }

    let cert_pem = fs::read_to_string(cert_path)
        .with_context(|| format!("Erro ao ler certificado TLS em {}", cert_path.display()))?;
    let key_pem = fs::read_to_string(key_path)
        .with_context(|| format!("Erro ao ler chave privada TLS em {}", key_path.display()))?;

    let certs = parse_pem_certs(&cert_pem)?;
    if certs.is_empty() {
        bail!("Nenhum certificado X.509 válido encontrado em {}", cert_path.display());
    }
    let key = parse_pem_private_key(&key_pem)?;

    let mut digest = Sha256::new();
    digest.update(certs[0].as_ref());
    let cert_sha256_bytes: [u8; 32] = digest.finalize().into();
    let cert_sha256 = format_sha256_colon(&cert_sha256_bytes);

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("Versões TLS inválidas")?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("Certificado ou chave TLS incompatível")?;

    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    Ok(LoadedTls {
        server_config: Arc::new(cfg),
        cert_sha256,
        cert_sha256_bytes,
    })
}

pub fn generate_self_signed_cert(
    cert_path: &Path,
    key_path: &Path,
    server_name: &str,
    public_host: Option<&str>,
) -> Result<()> {
    if let Some(parent) = cert_path.parent() {
        fs::create_dir_all(parent)?;
        restrict_dir_permissions(parent)?;
    }
    if let Some(parent) = key_path.parent() {
        fs::create_dir_all(parent)?;
        restrict_dir_permissions(parent)?;
    }

    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, format!("PasteShared ({server_name})"));
    params
        .distinguished_name
        .push(DnType::OrganizationName, "PasteShared Personal");

    params.subject_alt_names.push(SanType::DnsName("localhost".try_into()?));
    params.subject_alt_names.push(SanType::IpAddress("127.0.0.1".parse::<IpAddr>()?));
    params.subject_alt_names.push(SanType::IpAddress("::1".parse::<IpAddr>()?));

    if let Some(ts_ip) = detect_tailscale_ipv4() {
        params.subject_alt_names.push(SanType::IpAddress(IpAddr::V4(ts_ip)));
    }
    for lan_ip in detect_lan_ipv4s() {
        params.subject_alt_names.push(SanType::IpAddress(IpAddr::V4(lan_ip)));
    }
    if let Some(host) = public_host.map(str::trim).filter(|s| !s.is_empty()) {
        let bare = host
            .trim_start_matches("https://")
            .split(':')
            .next()
            .unwrap_or(host);
        if let Ok(ip) = bare.parse::<IpAddr>() {
            params.subject_alt_names.push(SanType::IpAddress(ip));
        } else if let Ok(dns) = bare.try_into() {
            params.subject_alt_names.push(SanType::DnsName(dns));
        }
    }

    let key_pair = KeyPair::generate().context("Erro ao gerar par de chaves ECDSA")?;
    let cert = params
        .self_signed(&key_pair)
        .context("Erro ao assinar certificado X.509")?;

    fs::write(cert_path, cert.pem())
        .with_context(|| format!("Erro ao gravar {}", cert_path.display()))?;
    fs::write(key_path, key_pair.serialize_pem())
        .with_context(|| format!("Erro ao gravar {}", key_path.display()))?;
    restrict_file_permissions(key_path)?;

    Ok(())
}

fn parse_pem_blocks(pem: &str, label_prefix: &str) -> Result<Vec<(String, Vec<u8>)>> {
    let mut blocks = Vec::new();
    let mut current_label: Option<String> = None;
    let mut b64 = String::new();

    for line in pem.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("-----BEGIN ") {
            if let Some(label) = rest.strip_suffix("-----") {
                if label.contains(label_prefix) {
                    current_label = Some(label.to_string());
                    b64.clear();
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("-----END ") {
            if let Some(label) = rest.strip_suffix("-----") {
                if current_label.as_deref() == Some(label) {
                    let der = STANDARD
                        .decode(b64.as_bytes())
                        .with_context(|| format!("Base64 inválido no bloco PEM {label}"))?;
                    blocks.push((label.to_string(), der));
                    current_label = None;
                    b64.clear();
                }
            }
        } else if current_label.is_some() {
            b64.push_str(trimmed);
        }
    }

    Ok(blocks)
}

fn parse_pem_certs(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    let blocks = parse_pem_blocks(pem, "CERTIFICATE")?;
    Ok(blocks
        .into_iter()
        .filter(|(label, _)| label == "CERTIFICATE")
        .map(|(_, der)| CertificateDer::from(der))
        .collect())
}

fn parse_pem_private_key(pem: &str) -> Result<PrivateKeyDer<'static>> {
    let blocks = parse_pem_blocks(pem, "PRIVATE KEY")?;
    for (label, der) in blocks {
        match label.as_str() {
            "PRIVATE KEY" => return Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der))),
            "RSA PRIVATE KEY" => return Ok(PrivateKeyDer::Pkcs1(der.into())),
            "EC PRIVATE KEY" => return Ok(PrivateKeyDer::Sec1(der.into())),
            _ => {}
        }
    }
    bail!("Nenhuma chave privada PEM suportada encontrada")
}
