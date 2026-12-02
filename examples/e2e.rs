// Copyright (c) 2024 Vladimir Krinitsyn (DBinvent.com)
//! The end-to-end test's programs (e2e/run.sh): signon as a site runs it, and a mock identity
//! provider beside it, each a process of its own. Built with `--features labac`.
//!
//! ```text
//! e2e site   --db <url> --listen <host:port>      signon's router at /account, as README "Using it"
//! e2e idp    --listen <host:port> --key <pem> --x <b64> --y <b64>
//!                                                 an OIDC provider: its key (ES256) at /jwks.json, an
//!                                                 ID token at /token?user=<who>&groups=<g,..>[&aud=<a>]
//! e2e setup  --db <url>                           the provider's groups to labac groups, a queue's
//!                                                 levels on the approval scale, an account to log in
//! e2e signin <who> --db <url> --idp <url> --groups <g,..> [--aud <a>]
//!                                                 a sign-in: the ID token verified, the account, the
//!                                                 rules run on its groups; says the subject as JSON
//! ```
//!
//! The site and the provider stop cleanly on SIGTERM.
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

const AUDIENCE: &str = "signon-e2e";
const QUEUE: &str = "pay";
/// the provider's groups and each one's level on the queue (signon's approval scale); the
/// board's on every queue
const LEVELS: &[(&str, &str, i16)] = &[("reviewers", QUEUE, 3), ("approvers", QUEUE, 4), ("officers", QUEUE, 5), ("board", "*", 6)];
const GROUPS: &[&str] = &["requesters", "reviewers", "approvers", "officers", "board"];
/// the account the HTTP sign-in uses, and its password
pub const LOGIN: (&str, &str) = ("ann@e2e.example", "a long enough e2e password 2026");

fn arg(a: &[String], name: &str) -> Option<String> {
    a.iter().position(|x| x == name).and_then(|i| a.get(i + 1).cloned())
}
fn need(a: &[String], name: &str) -> String {
    arg(a, name).unwrap_or_else(|| {
        eprintln!("e2e: {name} is needed");
        std::process::exit(2)
    })
}
fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().collect();
    let r = match a.get(1).map(String::as_str) {
        Some("site") => site(&a).await,
        Some("idp") => idp(&a).await,
        Some("setup") => setup(&a).await,
        Some("signin") => signin(&a).await,
        _ => Err("site | idp | setup | signin".to_string()),
    };
    if let Err(e) = r {
        eprintln!("e2e: {e}");
        std::process::exit(1);
    }
}

async fn pool(a: &[String]) -> Result<sqlx::PgPool, String> {
    sqlx::postgres::PgPoolOptions::new().max_connections(5).connect(&need(a, "--db")).await.map_err(|e| e.to_string())
}

async fn stopped() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("SIGTERM");
    tokio::select! { _ = term.recv() => {}, _ = tokio::signal::ctrl_c() => {} }
}

// ── the site ────────────────────────────────────────────────────────────────
async fn site(a: &[String]) -> Result<(), String> {
    let db = need(a, "--db");
    let listen = need(a, "--listen");
    signon::migrate(&db).await.map_err(|e| e.to_string())?;
    let p = pool(a).await?;
    let config = signon::Config::new("signon e2e", format!("http://{listen}")).with_env();
    let state = signon::AccountState::from_env_with_mailer(p, config, signon::Mailer::disabled()).await.map_err(|e| e.to_string())?;
    let app = axum::Router::new().nest("/account", signon::router(state));
    let l = tokio::net::TcpListener::bind(&listen).await.map_err(|e| e.to_string())?;
    println!("site on http://{listen}/account");
    axum::serve(l, app).with_graceful_shutdown(stopped()).await.map_err(|e| e.to_string())
}

// ── the identity provider ───────────────────────────────────────────────────
async fn idp(a: &[String]) -> Result<(), String> {
    let listen = need(a, "--listen");
    let issuer = format!("http://{listen}");
    let pem = std::fs::read(need(a, "--key")).map_err(|e| e.to_string())?;
    let enc = jsonwebtoken::EncodingKey::from_ec_pem(&pem).map_err(|e| e.to_string())?;
    let jwks = serde_json::json!({ "keys": [{ "kty": "EC", "crv": "P-256", "kid": "e2e", "alg": "ES256", "use": "sig",
        "x": need(a, "--x"), "y": need(a, "--y") }] }).to_string();
    let l = tokio::net::TcpListener::bind(&listen).await.map_err(|e| e.to_string())?;
    println!("identity provider on {issuer}");
    let serve = async {
        loop {
            let Ok((mut s, _)) = l.accept().await else { continue };
            let mut buf = vec![0u8; 8192];
            let n = s.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
            let (status, body) = if path == "/jwks.json" {
                ("200 OK", jwks.clone())
            } else if let Some(q) = path.strip_prefix("/token?") {
                let q: BTreeMap<&str, &str> = q.split('&').filter_map(|kv| kv.split_once('=')).collect();
                let who = q.get("user").copied().unwrap_or("");
                let groups: Vec<&str> = q.get("groups").map(|g| g.split(',').filter(|x| !x.is_empty()).collect()).unwrap_or_default();
                let claims = serde_json::json!({ "iss": issuer, "aud": q.get("aud").copied().unwrap_or(AUDIENCE), "sub": who,
                    "email": format!("{who}@e2e.example"), "email_verified": true, "name": who, "groups": groups,
                    "iat": now(), "exp": now() + 600 });
                let mut h = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
                h.kid = Some("e2e".into());
                match jsonwebtoken::encode(&h, &claims, &enc) {
                    Ok(t) => ("200 OK", serde_json::json!({ "id_token": t }).to_string()),
                    Err(e) => ("500 Internal Server Error", serde_json::json!({ "error": e.to_string() }).to_string()),
                }
            } else {
                ("404 Not Found", "{}".to_string())
            };
            let _ = s.write_all(format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()).as_bytes()).await;
        }
    };
    tokio::select! { _ = serve => {}, _ = stopped() => {} }
    Ok(())
}

/// a GET over plain HTTP on the loopback, the body back
async fn get(url: &str) -> Result<String, String> {
    let rest = url.strip_prefix("http://").ok_or("an http:// url")?;
    let (host, path) = rest.split_once('/').map(|(h, p)| (h.to_string(), format!("/{p}"))).unwrap_or((rest.to_string(), "/".into()));
    let mut s = tokio::net::TcpStream::connect(&host).await.map_err(|e| format!("{host}: {e}"))?;
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes()).await.map_err(|e| e.to_string())?;
    let mut out = String::new();
    s.read_to_string(&mut out).await.map_err(|e| e.to_string())?;
    Ok(out.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default())
}

// ── the rules and the levels ────────────────────────────────────────────────
async fn setup(a: &[String]) -> Result<(), String> {
    use signon::labac::{add_entry, add_rule, put_resource, Entry, MatchKind, Resource, Rule};
    signon::migrate(&need(a, "--db")).await.map_err(|e| e.to_string())?;
    let p = pool(a).await?;
    let e = |x: anyhow::Error| x.to_string();
    for q in ["DELETE FROM labac_rules WHERE source = 'oidc' AND claim = 'groups'", "DELETE FROM labac_entries WHERE kind = 'queue'"] {
        sqlx::query(q).execute(&p).await.map_err(|x| x.to_string())?;
    }
    // each provider group to the labac group of the same name
    for g in GROUPS {
        add_rule(&p, &Rule { id: 0, source: "oidc".into(), claim: "groups".into(), kind: MatchKind::Name, pattern: (*g).into(),
            group: Some((*g).into()), label_key: None, label_value: None, level: 0, ceiling: None, pg_role: None,
            level_name: None, level_value: None }).await.map_err(e)?;
    }
    put_resource(&p, &Resource { kind: "queue".into(), id: QUEUE.into(), ..Default::default() }).await.map_err(e)?;
    for (g, r, l) in LEVELS {
        add_entry(&p, &Entry { kind: "queue".into(), resource: (*r).into(), group: (*g).into(), level: *l, ..Default::default() })
            .await.map_err(e)?;
    }
    // the account the HTTP sign-in uses, with a role
    let id = match signon::api::add_account(&p, LOGIN.0, LOGIN.1).await.map_err(e)? {
        Some(id) => id,
        None => sqlx::query_scalar::<_, uuid::Uuid>("SELECT id FROM users WHERE email = $1").bind(LOGIN.0).fetch_one(&p).await
            .map_err(|x| x.to_string())?,
    };
    signon::api::add_role(&p, "requester").await.map_err(e)?;
    signon::grant_role(&p, id, "requester").await.map_err(e)?;
    println!("set up: {} rules, the queue `{QUEUE}`'s levels, {}", GROUPS.len(), LOGIN.0);
    Ok(())
}

// ── a sign-in ───────────────────────────────────────────────────────────────
async fn signin(a: &[String]) -> Result<(), String> {
    let who = a.get(2).cloned().ok_or("signin <who>")?;
    let idp = need(a, "--idp");
    let groups = arg(a, "--groups").unwrap_or_default();
    let aud = arg(a, "--aud").map(|x| format!("&aud={x}")).unwrap_or_default();
    let p = pool(a).await?;
    let body = get(&format!("{idp}/token?user={who}&groups={groups}{aud}")).await?;
    let token = serde_json::from_str::<serde_json::Value>(&body).ok()
        .and_then(|v| v["id_token"].as_str().map(String::from)).ok_or(format!("no token from {idp}: {body}"))?;
    // the token verified - its signature against the provider's keys, issuer, audience, time
    let idc = signon::jwt::verify_id_token(&token, &format!("{idp}/jwks.json"), &idp, AUDIENCE, None).await
        .map_err(|e| format!("refused: {e}"))?;
    let email = format!("{who}@e2e.example");
    let id = match signon::api::add_account(&p, &email, "an e2e person's long password").await.map_err(|e| e.to_string())? {
        Some(id) => id,
        None => sqlx::query_scalar::<_, uuid::Uuid>("SELECT id FROM users WHERE email = $1").bind(&email).fetch_one(&p).await
            .map_err(|e| e.to_string())?,
    };
    let s = signon::labac::remap(&p, id, &signon::labac::claims_of_oidc(&idc)).await.map_err(|e| e.to_string())?;
    let acl = signon::labac::load_acl(&p).await.map_err(|e| e.to_string())?;
    let can: BTreeMap<&str, bool> = ["view", "comment", "recommend", "approve", "veto", "override"].iter()
        .map(|act| (*act, acl.allowed(&s, "queue", QUEUE, act))).collect();
    let other = acl.allowed(&s, "queue", "other", "view");
    println!("{}", serde_json::json!({ "groups": s.groups, "version": s.version, "can": can, "other_queue_view": other }));
    Ok(())
}
