use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use reqwest::{multipart, Certificate, Client};
use serde_json::{json, Value};
use std::fs;
use std::io::{Cursor, Read};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as HttpServerBuilder;
use hyper_util::service::TowerToHyperService;
use axum::Extension;

use pasteshared::config::AppConfig;
use pasteshared::security::{
    decode_short_link_code, hash_pin, hmac_sha256, PairingManager,
};
use pasteshared::server::{build_router, ClientAddr, ServerState};
use pasteshared::tls::ensure_or_load_tls;

async fn spawn_test_server(
    tmp: &TempDir,
    allow_upload: bool,
    with_pin: bool,
) -> (SocketAddr, Certificate, String, Option<String>, [u8; 32], Arc<PairingManager>) {
    let config_dir = tmp.path().join("cfg");
    let shared_dir = tmp.path().join("shared");
    fs::create_dir_all(shared_dir.join("projetos")).unwrap();
    fs::write(shared_dir.join("leia-me.txt"), b"0123456789ABCDEF").unwrap();
    fs::write(shared_dir.join("projetos/notas.md"), b"# Notas importantes").unwrap();

    let pin_hash = if with_pin {
        Some(hash_pin("segredo123").unwrap())
    } else {
        None
    };
    let mut cfg = AppConfig::new("PC-Teste".into(), "127.0.0.1:0".into(), pin_hash);
    cfg.permissions.allow_upload = allow_upload;
    cfg.add_root("Documentos".into(), shared_dir.clone(), false).unwrap();

    let cert_path = config_dir.join("certs/server.crt");
    let key_path = config_dir.join("certs/server.key");
    let tls = ensure_or_load_tls(&cert_path, &key_path, "PC-Teste", None, true).unwrap();
    cfg.tls.cert_sha256 = tls.cert_sha256.clone();
    cfg.save(&config_dir).unwrap();

    let cert_pem = fs::read(&cert_path).unwrap();
    let reqwest_cert = Certificate::from_pem(&cert_pem).unwrap();

    let pairing = Arc::new(PairingManager::new(Some(config_dir.clone())));
    let ticket = pairing
        .issue_ticket_for_endpoint(
            Duration::from_secs(300),
            Some(Ipv4Addr::new(100, 77, 12, 5)),
            8443,
        )
        .unwrap();

    let state = ServerState::new(
        config_dir.clone(),
        cfg.clone(),
        pairing.clone(),
        tls.cert_sha256_bytes,
    );
    let router = build_router(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(tls.server_config);

    tokio::spawn(async move {
        loop {
            let Ok((tcp, peer)) = listener.accept().await else { break };
            let acc = acceptor.clone();
            let app = router.clone().layer(Extension(ClientAddr(peer.ip())));
            tokio::spawn(async move {
                if let Ok(tls_stream) = acc.accept(tcp).await {
                    let io = TokioIo::new(tls_stream);
                    let svc = TowerToHyperService::new(app);
                    let _ = HttpServerBuilder::new(TokioExecutor::new())
                        .serve_connection_with_upgrades(io, svc)
                        .await;
                }
            });
        }
    });

    (
        addr,
        reqwest_cert,
        ticket.code,
        ticket.link_code,
        tls.cert_sha256_bytes,
        pairing,
    )
}

#[tokio::test]
async fn end_to_end_tls_pairing_range_zip_upload_and_jail() {
    let tmp = TempDir::new().unwrap();
    let (addr, cert, pairing_code, _link_code, _cert_bytes, _pairing) =
        spawn_test_server(&tmp, false, true).await;
    let base = format!("https://127.0.0.1:{}", addr.port());

    let client = Client::builder()
        .add_root_certificate(cert)
        .build()
        .unwrap();

    // 1. Health check works over TLS
    let health: Value = client
        .get(format!("{base}/api/v1/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["status"], "ok");
    assert_eq!(health["server_name"], "PC-Teste");

    // 2. Info without token is rejected
    let unauth = client.get(format!("{base}/api/v1/info")).send().await.unwrap();
    assert_eq!(unauth.status(), 401);

    // 3. Pairing with wrong PIN fails
    let bad_pin = client
        .post(format!("{base}/api/v1/pair"))
        .json(&json!({
            "pairing_code": pairing_code,
            "pin": "errado999",
            "device_name": "Pixel 9"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_pin.status(), 401);

    // 4. Pairing with valid PIN + code succeeds
    let pair_ok: Value = client
        .post(format!("{base}/api/v1/pair"))
        .json(&json!({
            "pairing_code": pairing_code,
            "pin": "segredo123",
            "device_name": "Pixel 9"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let token = pair_ok["token"].as_str().unwrap().to_string();

    // 5. Reusing single-use pairing code fails
    let reuse = client
        .post(format!("{base}/api/v1/pair"))
        .json(&json!({
            "pairing_code": pairing_code,
            "pin": "segredo123",
            "device_name": "Outro"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reuse.status(), 401);

    // 6. Info & list
    let info: Value = client
        .get(format!("{base}/api/v1/info"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info["capabilities"]["allow_upload"], false);
    assert_eq!(info["roots"][0]["id"], "documentos");

    let list: Value = client
        .get(format!("{base}/api/v1/list?root=documentos&path="))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let entries = list["entries"].as_array().unwrap();
    assert_eq!(entries[0]["name"], "projetos");
    assert_eq!(entries[0]["is_dir"], true);
    assert_eq!(entries[1]["name"], "leia-me.txt");

    // 7. Full download & Range 206 partial content
    let full_bytes = client
        .get(format!("{base}/api/v1/download?root=documentos&path=leia-me.txt"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(&full_bytes[..], b"0123456789ABCDEF");

    let partial = client
        .get(format!("{base}/api/v1/download?root=documentos&path=leia-me.txt"))
        .bearer_auth(&token)
        .header("Range", "bytes=4-9")
        .send()
        .await
        .unwrap();
    assert_eq!(partial.status(), 206);
    assert_eq!(partial.bytes().await.unwrap().as_ref(), b"456789");

    // 8. Path traversal blocked
    for bad in ["../cfg/config.toml", "projetos/../../cfg/config.toml", r"projetos\notas.md", "/etc/passwd"] {
        let resp = client
            .get(format!("{base}/api/v1/download"))
            .query(&[("root", "documentos"), ("path", bad)])
            .bearer_auth(&token)
            .send()
            .await
            .unwrap();
        assert!(resp.status() == 400 || resp.status() == 403, "expected rejection for {bad}, got {}", resp.status());
    }

    // 9. ZIP archive streaming
    let zip_bytes = client
        .get(format!("{base}/api/v1/archive?root=documentos&path=projetos"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let mut archive = zip::ZipArchive::new(Cursor::new(zip_bytes)).unwrap();
    let mut found_notes = false;
    for i in 0..archive.len() {
        let mut f = archive.by_index(i).unwrap();
        if f.name().ends_with("notas.md") {
            let mut text = String::new();
            f.read_to_string(&mut text).unwrap();
            assert_eq!(text, "# Notas importantes");
            found_notes = true;
        }
    }
    assert!(found_notes);

    // 10. Upload blocked while allow_upload = false
    let form_blocked = multipart::Form::new()
        .part("file", multipart::Part::bytes(b"oi".to_vec()).file_name("teste.txt"));
    let upload_denied = client
        .post(format!("{base}/api/v1/upload?root=documentos&path="))
        .bearer_auth(&token)
        .multipart(form_blocked)
        .send()
        .await
        .unwrap();
    assert_eq!(upload_denied.status(), 403);

    // 11. Live reload when allow_upload is toggled in config.toml on disk
    let config_dir = tmp.path().join("cfg");
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut cfg = AppConfig::load(&config_dir).unwrap();
    cfg.permissions.allow_upload = true;
    cfg.save(&config_dir).unwrap();

    let form_ok = multipart::Form::new()
        .part("file", multipart::Part::bytes(b"enviado do android".to_vec()).file_name("foto.txt"));
    let upload_ok = client
        .post(format!("{base}/api/v1/upload?root=documentos&path=projetos"))
        .bearer_auth(&token)
        .multipart(form_ok)
        .send()
        .await
        .unwrap();
    assert_eq!(upload_ok.status(), 200);
    assert_eq!(
        fs::read(tmp.path().join("shared/projetos/foto.txt")).unwrap(),
        b"enviado do android"
    );

    // 12. Search finds the uploaded file
    let search: Value = client
        .get(format!("{base}/api/v1/search?root=documentos&q=foto"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(search["entries"][0]["rel_path"], "projetos/foto.txt");

    // 13. Unpair revokes the device immediately
    let unpair = client
        .post(format!("{base}/api/v1/unpair"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(unpair.status(), 204);

    let after_revoke = client
        .get(format!("{base}/api/v1/info"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(after_revoke.status(), 401);
}

#[tokio::test]
async fn short_link_code_hmac_challenge_pairing_works() {
    let tmp = TempDir::new().unwrap();
    let (addr, cert, _pairing_code, maybe_link_code, cert_bytes, _pairing) =
        spawn_test_server(&tmp, false, false).await;
    let link_code = maybe_link_code.expect("expected short link code");
    let (decoded_ip, decoded_port, secret) = decode_short_link_code(&link_code).unwrap();
    assert_eq!(decoded_ip, Ipv4Addr::new(100, 77, 12, 5));
    assert_eq!(decoded_port, 8443);

    let base = format!("https://127.0.0.1:{}", addr.port());
    let client = Client::builder()
        .add_root_certificate(cert)
        .build()
        .unwrap();

    // 1. Fetch challenge nonce
    let ch: Value = client
        .get(format!("{base}/api/v1/pair-challenge"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ch["requires_pin"], false);
    let nonce_b64 = ch["server_nonce"].as_str().unwrap().to_string();
    let nonce_bytes = URL_SAFE_NO_PAD.decode(nonce_b64.as_bytes()).unwrap();

    // 2. Tampered proof is rejected
    let bad_resp = client
        .post(format!("{base}/api/v1/pair-code"))
        .json(&json!({
            "server_nonce": nonce_b64,
            "client_proof": URL_SAFE_NO_PAD.encode([0u8; 32]),
            "device_name": "Celular Teste"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_resp.status(), 401);

    // 3. Valid HMAC proof bound to TLS cert SHA-256 + nonce succeeds
    let ch2: Value = client
        .get(format!("{base}/api/v1/pair-challenge"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let nonce2_b64 = ch2["server_nonce"].as_str().unwrap().to_string();
    let nonce2_bytes = URL_SAFE_NO_PAD.decode(nonce2_b64.as_bytes()).unwrap();

    let mut msg = Vec::new();
    msg.extend_from_slice(b"pasteshared-client-pair:");
    msg.extend_from_slice(&cert_bytes);
    msg.extend_from_slice(&nonce2_bytes);
    let proof_b64 = URL_SAFE_NO_PAD.encode(hmac_sha256(&secret, &msg));

    let pair_ok: Value = client
        .post(format!("{base}/api/v1/pair-code"))
        .json(&json!({
            "server_nonce": nonce2_b64,
            "client_proof": proof_b64,
            "device_name": "Celular Teste"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let token = pair_ok["token"].as_str().unwrap();
    let server_proof_b64 = pair_ok["server_proof"].as_str().unwrap();

    // Verify mutual server proof
    let mut ack_msg = Vec::new();
    ack_msg.extend_from_slice(b"pasteshared-server-ack:");
    ack_msg.extend_from_slice(&cert_bytes);
    ack_msg.extend_from_slice(&nonce2_bytes);
    ack_msg.extend_from_slice(token.as_bytes());
    let expected_server_proof = URL_SAFE_NO_PAD.encode(hmac_sha256(&secret, &ack_msg));
    assert_eq!(server_proof_b64, expected_server_proof);

    // 4. Token works on /api/v1/info & power commands blocked by default
    let info: Value = client
        .get(format!("{base}/api/v1/info"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info["capabilities"]["allow_power_commands"], false);

    let power_denied = client
        .post(format!("{base}/api/v1/power"))
        .bearer_auth(token)
        .json(&json!({ "action": "sleep" }))
        .send()
        .await
        .unwrap();
    assert_eq!(power_denied.status(), 403);

    // 5. No further challenges remain after single-use consumption
    let _ = nonce_bytes;
    let ch_after = client
        .get(format!("{base}/api/v1/pair-challenge"))
        .send()
        .await
        .unwrap();
    assert_eq!(ch_after.status(), 400);
}
