use anyhow::{bail, Context, Result};
use argon2::password_hash::SaltString;
use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

use crate::config::restrict_file_permissions;
use crate::net::{is_tailscale_ipv4};

const PAIRING_ALPHABET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
pub const DEFAULT_PORT: u16 = 8443;

#[derive(Debug, Clone)]
pub struct PairingTicket {
    pub code: String,
    pub link_code: Option<String>,
    pub lan_link_code: Option<String>,
    pub link_secret: Option<[u8; 8]>,
    pub expires_at: Instant,
    pub expires_unix: u64,
    pub used: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedPairingTicket {
    code_hash: String,
    #[serde(default)]
    link_secrets_b64: Vec<String>,
    expires_unix: u64,
    used: bool,
}

#[derive(Debug, Clone)]
struct IssuedNonce {
    nonce: [u8; 16],
    expires_at: Instant,
}

#[derive(Debug)]
pub struct PairingManager {
    config_dir: Option<PathBuf>,
    active: Mutex<Option<PairingTicket>>,
    challenges: Mutex<Vec<IssuedNonce>>,
}

impl Default for PairingManager {
    fn default() -> Self {
        Self::new(None)
    }
}

impl PairingManager {
    pub fn new(config_dir: Option<PathBuf>) -> Self {
        Self {
            config_dir,
            active: Mutex::new(None),
            challenges: Mutex::new(Vec::new()),
        }
    }

    pub fn issue_ticket(&self, ttl: Duration) -> Result<PairingTicket> {
        self.issue_ticket_for_endpoint(ttl, None, DEFAULT_PORT)
    }

    pub fn issue_ticket_for_endpoint(
        &self,
        ttl: Duration,
        preferred_ip: Option<Ipv4Addr>,
        port: u16,
    ) -> Result<PairingTicket> {
        self.issue_ticket_for_endpoints(ttl, preferred_ip, None, port)
    }

    pub fn issue_ticket_for_endpoints(
        &self,
        ttl: Duration,
        primary_ip: Option<Ipv4Addr>,
        secondary_lan_ip: Option<Ipv4Addr>,
        port: u16,
    ) -> Result<PairingTicket> {
        let mut bytes = [0u8; 12];
        OsRng.fill_bytes(&mut bytes);
        let raw: String = bytes
            .iter()
            .map(|b| PAIRING_ALPHABET[(*b as usize) % PAIRING_ALPHABET.len()] as char)
            .collect();
        let code = format!("{}-{}-{}", &raw[0..4], &raw[4..8], &raw[8..12]);

        let mut secrets: Vec<[u8; 8]> = Vec::new();
        let (link_code, link_secret) = match primary_ip {
            Some(ip) => match encode_short_link_code(ip, port) {
                Ok((lc, sec)) => {
                    secrets.push(sec);
                    (Some(lc), Some(sec))
                }
                Err(_) => (None, None),
            },
            None => (None, None),
        };

        let lan_link_code = match secondary_lan_ip {
            Some(ip) if Some(ip) != primary_ip => match encode_short_link_code(ip, port) {
                Ok((lc, sec)) => {
                    secrets.push(sec);
                    Some(lc)
                }
                Err(_) => None,
            },
            _ => None,
        };

        let now_unix = current_unix_secs();
        let expires_unix = now_unix.saturating_add(ttl.as_secs());

        let ticket = PairingTicket {
            code: code.clone(),
            link_code,
            lan_link_code,
            link_secret,
            expires_at: Instant::now() + ttl,
            expires_unix,
            used: false,
        };

        if let Some(dir) = &self.config_dir {
            fs::create_dir_all(dir)?;
            let persisted = PersistedPairingTicket {
                code_hash: hash_token(&normalize_pairing_code(&code)),
                link_secrets_b64: secrets
                    .iter()
                    .map(|s| URL_SAFE_NO_PAD.encode(s))
                    .collect(),
                expires_unix,
                used: false,
            };
            let path = pairing_file_path(dir);
            let json = serde_json::to_string_pretty(&persisted)?;
            fs::write(&path, json)?;
            restrict_file_permissions(&path)?;
        }

        let mut guard = self.active.lock().expect("pairing mutex poisoned");
        *guard = Some(ticket.clone());
        Ok(ticket)
    }

    pub fn issue_challenge_nonce(&self) -> Option<String> {
        if !self.has_active_link_secret() {
            return None;
        }
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        let now = Instant::now();
        let mut guard = self.challenges.lock().expect("challenge mutex poisoned");
        guard.retain(|c| now < c.expires_at);
        if guard.len() >= 32 {
            guard.remove(0);
        }
        guard.push(IssuedNonce {
            nonce,
            expires_at: now + Duration::from_secs(120),
        });
        Some(URL_SAFE_NO_PAD.encode(nonce))
    }

    fn load_active_link_secrets(&self) -> Vec<[u8; 8]> {
        if let Some(dir) = &self.config_dir {
            let path = pairing_file_path(dir);
            if path.exists() {
                if let Ok(content) = fs::read_to_string(&path) {
                    if let Ok(persisted) = serde_json::from_str::<PersistedPairingTicket>(&content) {
                        if !persisted.used && current_unix_secs() <= persisted.expires_unix {
                            return persisted
                                .link_secrets_b64
                                .into_iter()
                                .filter_map(|b64| URL_SAFE_NO_PAD.decode(b64.as_bytes()).ok())
                                .filter(|raw| raw.len() == 8)
                                .map(|raw| {
                                    let mut arr = [0u8; 8];
                                    arr.copy_from_slice(&raw);
                                    arr
                                })
                                .collect();
                        }
                    }
                }
                return Vec::new();
            }
        }

        let guard = self.active.lock().expect("pairing mutex poisoned");
        match guard.as_ref() {
            Some(ticket) if !ticket.used && Instant::now() <= ticket.expires_at => {
                ticket.link_secret.into_iter().collect()
            }
            _ => Vec::new(),
        }
    }

    fn has_active_link_secret(&self) -> bool {
        !self.load_active_link_secrets().is_empty()
    }

    pub fn verify_and_consume_link_proof(
        &self,
        nonce_b64: &str,
        client_proof_b64: &str,
        cert_sha256_bytes: &[u8; 32],
    ) -> Option<[u8; 8]> {
        let nonce_raw = URL_SAFE_NO_PAD.decode(nonce_b64.trim().as_bytes()).ok()?;
        let proof_raw = URL_SAFE_NO_PAD
            .decode(client_proof_b64.trim().as_bytes())
            .ok()?;
        if nonce_raw.len() != 16 || proof_raw.len() != 32 {
            return None;
        }

        let mut nonce_arr = [0u8; 16];
        nonce_arr.copy_from_slice(&nonce_raw);

        // Verify challenge nonce was issued recently and has not expired
        let now = Instant::now();
        let nonce_valid = {
            let mut ch_guard = self.challenges.lock().expect("challenge mutex poisoned");
            ch_guard.retain(|c| now < c.expires_at);
            if let Some(pos) = ch_guard
                .iter()
                .position(|c| bool::from(c.nonce.ct_eq(&nonce_arr)))
            {
                ch_guard.remove(pos);
                true
            } else {
                false
            }
        };
        if !nonce_valid {
            return None;
        }

        let mut guard = self.active.lock().expect("pairing mutex poisoned");

        let secrets: Vec<[u8; 8]> = if let Some(dir) = &self.config_dir {
            let path = pairing_file_path(dir);
            if path.exists() {
                let content = fs::read_to_string(&path).ok()?;
                let persisted: PersistedPairingTicket = serde_json::from_str(&content).ok()?;
                if persisted.used || current_unix_secs() > persisted.expires_unix {
                    let _ = fs::remove_file(&path);
                    return None;
                }
                persisted
                    .link_secrets_b64
                    .into_iter()
                    .filter_map(|b64| URL_SAFE_NO_PAD.decode(b64.as_bytes()).ok())
                    .filter(|raw| raw.len() == 8)
                    .map(|raw| {
                        let mut arr = [0u8; 8];
                        arr.copy_from_slice(&raw);
                        arr
                    })
                    .collect()
            } else {
                return None;
            }
        } else {
            let t = guard.as_ref()?;
            if t.used || Instant::now() > t.expires_at {
                return None;
            }
            t.link_secret.into_iter().collect()
        };

        let mut msg = Vec::with_capacity(24 + 32 + 16);
        msg.extend_from_slice(b"pasteshared-client-pair:");
        msg.extend_from_slice(cert_sha256_bytes);
        msg.extend_from_slice(&nonce_arr);

        let matched_secret = secrets.into_iter().find(|secret| {
            let expected = hmac_sha256(secret, &msg);
            bool::from(expected.ct_eq(&proof_raw))
        })?;

        // Proof matched -> consume single-use ticket
        if let Some(dir) = &self.config_dir {
            let _ = fs::remove_file(pairing_file_path(dir));
        }
        if let Some(t) = guard.as_mut() {
            t.used = true;
        }
        Some(matched_secret)
    }

    pub fn consume_if_valid(&self, submitted_code: &str) -> bool {
        let normalized = normalize_pairing_code(submitted_code);
        if normalized.is_empty() {
            return false;
        }
        let mut guard = self.active.lock().expect("pairing mutex poisoned");

        if let Some(dir) = &self.config_dir {
            let path = pairing_file_path(dir);
            if path.exists() {
                if let Ok(content) = fs::read_to_string(&path) {
                    if let Ok(persisted) = serde_json::from_str::<PersistedPairingTicket>(&content) {
                        let now_unix = current_unix_secs();
                        if !persisted.used && now_unix <= persisted.expires_unix {
                            let submitted_hash = hash_token(&normalized);
                            if constant_time_eq_str(&persisted.code_hash, &submitted_hash) {
                                let _ = fs::remove_file(&path);
                                *guard = None;
                                return true;
                            }
                        } else {
                            let _ = fs::remove_file(&path);
                        }
                    }
                }
                return false;
            }
        }

        let Some(ticket) = guard.as_mut() else {
            return false;
        };
        if ticket.used || Instant::now() > ticket.expires_at {
            return false;
        }
        let expected = normalize_pairing_code(&ticket.code);
        if constant_time_eq_str(&expected, &normalized) {
            ticket.used = true;
            return true;
        }
        false
    }
}

fn pairing_file_path(dir: &Path) -> PathBuf {
    dir.join("pending_pairing.json")
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn normalize_pairing_code(input: &str) -> String {
    input
        .trim()
        .chars()
        .filter(|c| *c != '-' && !c.is_whitespace())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let mut h = Sha256::new();
        h.update(key);
        k_block[..32].copy_from_slice(&h.finalize());
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn checksum4(prefix: char, top56: u64) -> u64 {
    let mut h = Sha256::new();
    h.update([prefix as u8]);
    h.update(top56.to_be_bytes());
    let digest = h.finalize();
    (digest[0] & 0x0f) as u64
}

fn encode_base32_60(val60: u64) -> String {
    let mut out = String::with_capacity(14);
    for idx in 0..12 {
        let shift = (11 - idx) * 5;
        let nibble = ((val60 >> shift) & 0x1f) as usize;
        out.push(PAIRING_ALPHABET[nibble] as char);
        if idx == 3 || idx == 7 {
            out.push('-');
        }
    }
    out
}

fn decode_base32_char(c: char) -> Option<u64> {
    let up = c.to_ascii_uppercase() as u8;
    PAIRING_ALPHABET.iter().position(|&b| b == up).map(|i| i as u64)
}

/// Encodes an IPv4 (Tailscale or private LAN) + single-use secret into a compact 12-char link code:
/// - `T-XXXX-XXXX-XXXX` for Tailscale (`100.64.0.0/10`)
/// - `W-XXXX-XXXX-XXXX` for Wi-Fi LAN (`192.168.0.0/16` or `172.16.0.0/12`)
/// - `X-XXXX-XXXX-XXXX` for LAN (`10.0.0.0/8`)
/// Appends `:PORT` only when `port != 8443`.
pub fn encode_short_link_code(ip: Ipv4Addr, port: u16) -> Result<(String, [u8; 8])> {
    let o = ip.octets();
    let mut rng_bytes = [0u8; 8];
    OsRng.fill_bytes(&mut rng_bytes);
    let rand_u64 = u64::from_be_bytes(rng_bytes);

    let (prefix, top56, secret_val): (char, u64, u64) = if is_tailscale_ipv4(ip) {
        let ip22 = (((o[1] - 64) as u64) << 16) | ((o[2] as u64) << 8) | (o[3] as u64);
        let secret34 = rand_u64 & ((1u64 << 34) - 1);
        let top56 = (ip22 << 34) | secret34;
        ('T', top56, secret34)
    } else if o[0] == 192 && o[1] == 168 {
        let ip20 = ((o[2] as u64) << 8) | (o[3] as u64);
        let secret35 = rand_u64 & ((1u64 << 35) - 1);
        let top56 = (ip20 << 35) | secret35; // bit 55 is 0 -> 192.168
        ('W', top56, secret35)
    } else if o[0] == 172 && (16..=31).contains(&o[1]) {
        let ip20 = (((o[1] - 16) as u64) << 16) | ((o[2] as u64) << 8) | (o[3] as u64);
        let secret35 = rand_u64 & ((1u64 << 35) - 1);
        let top56 = (1u64 << 55) | (ip20 << 35) | secret35; // bit 55 is 1 -> 172.16..31
        ('W', top56, secret35)
    } else if o[0] == 10 {
        let ip24 = ((o[1] as u64) << 16) | ((o[2] as u64) << 8) | (o[3] as u64);
        let secret32 = rand_u64 & ((1u64 << 32) - 1);
        let top56 = (ip24 << 32) | secret32;
        ('X', top56, secret32)
    } else {
        bail!("Endereço IPv4 {ip} não suportado para código curto.");
    };

    let csum = checksum4(prefix, top56);
    let val60 = (top56 << 4) | csum;
    let body = encode_base32_60(val60);
    let full_code = if port == DEFAULT_PORT {
        format!("{prefix}-{body}")
    } else {
        format!("{prefix}-{body}:{port}")
    };
    Ok((full_code, secret_val.to_be_bytes()))
}

pub fn decode_short_link_code(raw: &str) -> Result<(Ipv4Addr, u16, [u8; 8])> {
    let trimmed = raw.trim();
    let (code_part, port) = match trimmed.rsplit_once(':') {
        Some((left, p_str)) => {
            let port: u16 = p_str.trim().parse().context("Porta inválida no código")?;
            (left.trim(), port)
        }
        None => (trimmed, DEFAULT_PORT),
    };

    let cleaned: String = code_part
        .chars()
        .filter(|c| *c != '-' && !c.is_whitespace())
        .map(|c| c.to_ascii_uppercase())
        .collect();

    let mut chars = cleaned.chars();
    let prefix = chars.next().context("Código vazio")?;
    if !matches!(prefix, 'T' | 'W' | 'X') {
        bail!("Prefixo de código inválido");
    }

    let body: String = chars.collect();
    if body.len() != 12 {
        bail!("O código deve ter 12 caracteres após '{prefix}-'");
    }

    let mut val60: u64 = 0;
    for ch in body.chars() {
        let nibble = decode_base32_char(ch)
            .with_context(|| format!("Caractere inválido no código: '{ch}'"))?;
        val60 = (val60 << 5) | nibble;
    }

    let top56 = val60 >> 4;
    let got_csum = val60 & 0x0f;
    if checksum4(prefix, top56) != got_csum {
        bail!("Código digitado incorretamente (verifique os caracteres).");
    }

    let (ip, secret_val) = match prefix {
        'T' => {
            let ip22 = top56 >> 34;
            let secret34 = top56 & ((1u64 << 34) - 1);
            let o1 = ((ip22 >> 16) as u8) + 64;
            let o2 = ((ip22 >> 8) & 0xff) as u8;
            let o3 = (ip22 & 0xff) as u8;
            (Ipv4Addr::new(100, o1, o2, o3), secret34)
        }
        'W' => {
            let is_172 = ((top56 >> 55) & 1) == 1;
            let ip20 = (top56 >> 35) & ((1u64 << 20) - 1);
            let secret35 = top56 & ((1u64 << 35) - 1);
            let ip = if is_172 {
                let o1 = ((ip20 >> 16) as u8) + 16;
                let o2 = ((ip20 >> 8) & 0xff) as u8;
                let o3 = (ip20 & 0xff) as u8;
                Ipv4Addr::new(172, o1, o2, o3)
            } else {
                let o2 = ((ip20 >> 8) & 0xff) as u8;
                let o3 = (ip20 & 0xff) as u8;
                Ipv4Addr::new(192, 168, o2, o3)
            };
            (ip, secret35)
        }
        'X' => {
            let ip24 = top56 >> 32;
            let secret32 = top56 & ((1u64 << 32) - 1);
            let o1 = ((ip24 >> 16) & 0xff) as u8;
            let o2 = ((ip24 >> 8) & 0xff) as u8;
            let o3 = (ip24 & 0xff) as u8;
            (Ipv4Addr::new(10, o1, o2, o3), secret32)
        }
        _ => unreachable!(),
    };

    Ok((ip, port, secret_val.to_be_bytes()))
}

pub fn hash_pin(pin: &str) -> Result<String> {
    if pin.chars().count() < 6 {
        bail!("O PIN/senha de acesso deve ter pelo menos 6 caracteres.");
    }
    let salt = SaltString::generate(&mut OsRng);
    let params = Params::new(19_456, 2, 1, None)
        .map_err(|e| anyhow::anyhow!("Parâmetros Argon2 inválidos: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let hash = argon2
        .hash_password(pin.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("Falha ao gerar hash Argon2id: {e}"))?;
    Ok(hash.to_string())
}

pub fn verify_pin(pin: &str, phc_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(pin.as_bytes(), &parsed)
        .is_ok()
}

pub fn generate_device_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn hash_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hex_encode(&hasher.finalize())
}

pub fn constant_time_eq_str(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn format_sha256_colon(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

#[derive(Debug, Clone)]
struct FailureRecord {
    failures: u32,
    window_start: Instant,
    locked_until: Option<Instant>,
}

#[derive(Debug)]
pub struct RateLimiter {
    entries: Mutex<HashMap<IpAddr, FailureRecord>>,
    max_failures: u32,
    window: Duration,
    base_lockout: Duration,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new(5, Duration::from_secs(300), Duration::from_secs(60))
    }
}

impl RateLimiter {
    pub fn new(max_failures: u32, window: Duration, base_lockout: Duration) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            max_failures,
            window,
            base_lockout,
        }
    }

    pub fn check_blocked(&self, ip: IpAddr) -> Option<Duration> {
        let mut guard = self.entries.lock().expect("rate limiter mutex poisoned");
        let now = Instant::now();
        if let Some(rec) = guard.get(&ip) {
            if let Some(until) = rec.locked_until {
                if now < until {
                    return Some(until.duration_since(now));
                }
            }
        }
        if guard.len() > 4096 {
            guard.retain(|_, v| {
                v.locked_until.map(|u| now < u).unwrap_or(false)
                    || now.duration_since(v.window_start) < self.window
            });
        }
        None
    }

    pub fn record_failure(&self, ip: IpAddr) {
        let mut guard = self.entries.lock().expect("rate limiter mutex poisoned");
        let now = Instant::now();
        let entry = guard.entry(ip).or_insert(FailureRecord {
            failures: 0,
            window_start: now,
            locked_until: None,
        });
        if now.duration_since(entry.window_start) > self.window {
            entry.failures = 0;
            entry.window_start = now;
            entry.locked_until = None;
        }
        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= self.max_failures {
            let exponent = (entry.failures - self.max_failures).min(4);
            let mult = 1u32 << exponent;
            let lock_dur = (self.base_lockout * mult).min(Duration::from_secs(900));
            entry.locked_until = Some(now + lock_dur);
        }
    }

    pub fn record_success(&self, ip: IpAddr) {
        let mut guard = self.entries.lock().expect("rate limiter mutex poisoned");
        guard.remove(&ip);
    }
}

pub fn render_terminal_qr(data: &str) -> Result<String> {
    use qrcode::render::unicode;
    use qrcode::QrCode;

    let code = QrCode::new(data.as_bytes()).context("Falha ao gerar QR Code")?;
    let image = code
        .render::<unicode::Dense1x2>()
        .dark_color(unicode::Dense1x2::Light)
        .light_color(unicode::Dense1x2::Dark)
        .quiet_zone(true)
        .build();
    Ok(image)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_hash_and_verify_work() {
        let hash = hash_pin("minhaSenha99").unwrap();
        assert!(verify_pin("minhaSenha99", &hash));
        assert!(!verify_pin("errada", &hash));
        assert!(hash_pin("123").is_err());
    }

    #[test]
    fn pairing_ticket_is_single_use_and_case_insensitive() {
        let mgr = PairingManager::new(None);
        let ticket = mgr.issue_ticket(Duration::from_secs(60)).unwrap();
        let lower_no_dash = ticket.code.replace('-', "").to_lowercase();
        assert!(mgr.consume_if_valid(&lower_no_dash));
        assert!(!mgr.consume_if_valid(&ticket.code));
    }

    #[test]
    fn rate_limiter_blocks_after_max_failures() {
        let rl = RateLimiter::new(3, Duration::from_secs(60), Duration::from_secs(10));
        let ip: IpAddr = "192.168.1.55".parse().unwrap();
        assert!(rl.check_blocked(ip).is_none());
        rl.record_failure(ip);
        rl.record_failure(ip);
        assert!(rl.check_blocked(ip).is_none());
        rl.record_failure(ip);
        assert!(rl.check_blocked(ip).is_some());
        rl.record_success(ip);
        assert!(rl.check_blocked(ip).is_none());
    }

    #[test]
    fn short_link_code_roundtrip_and_checksum() {
        for ip in [
            Ipv4Addr::new(100, 101, 42, 7),
            Ipv4Addr::new(192, 168, 15, 22),
            Ipv4Addr::new(172, 24, 9, 100),
            Ipv4Addr::new(10, 0, 5, 19),
        ] {
            let (code, sec) = encode_short_link_code(ip, 8443).unwrap();
            let (dec_ip, dec_port, dec_sec) = decode_short_link_code(&code).unwrap();
            assert_eq!(ip, dec_ip);
            assert_eq!(8443, dec_port);
            assert_eq!(sec, dec_sec);

            let (code_p, sec_p) = encode_short_link_code(ip, 9443).unwrap();
            let (dec_ip2, dec_port2, dec_sec2) = decode_short_link_code(&code_p.to_lowercase()).unwrap();
            assert_eq!(ip, dec_ip2);
            assert_eq!(9443, dec_port2);
            assert_eq!(sec_p, dec_sec2);
        }
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_vector() {
        let mac = hmac_sha256(&[0x0bu8; 20], b"Hi There");
        assert_eq!(
            hex_encode(&mac),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }
}
