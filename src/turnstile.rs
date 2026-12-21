// Copyright (c) 2024 Vladimir Krinitsyn (DBinvent.com)
//! [turnstile] Cloudflare Turnstile: the bot check in front of the requests a bot repeats -
//! registration (action `signup`), sign-in (`login`), a password reset's mail (`reset`) and the
//! address typed for a provider's sign-in that gave none, Steam's (`confirm`).
//!
//! Off unless the site sets both `TURNSTILE_SITE_KEY` (the widget's, public: `GET
//! /account/turnstile` hands it to the pages) and `TURNSTILE_SECRET` (Siteverify's, never sent
//! anywhere but Siteverify). On, a request is refused `403` (`SO-E045`) before anything else of it
//! is looked at when its token is missing or too long, when Siteverify does not answer `success`,
//! when the action is another surface's, or when the hostname is not one of the site's
//! (`TURNSTILE_HOSTNAMES`, comma-separated; else the host of `APP_BASE_URL` - never `localhost`
//! in production). Siteverify unreachable or answering garbage: refused too (fail closed).
//!
//! A token is good for one Siteverify: the pages reset the widget after each try. The keys go on only
//! once the site's pages carry the widget: pages without it send no token, and are refused.

use std::sync::OnceLock;

/// Cloudflare's verification endpoint
pub const SITEVERIFY: &str = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
/// The longest token taken (Cloudflare's own limit)
pub const MAX_TOKEN: usize = 2048;
/// The surfaces and the action each widget is rendered with
pub const SIGNUP: &str = "signup";
pub const LOGIN: &str = "login";
pub const RESET: &str = "reset";
/// a sign-in through a provider that gave no address: the address typed, a code mailed to it
pub const CONFIRM: &str = "confirm";

/// The site's Turnstile settings
#[derive(Clone)]
pub struct Turnstile {
    /// The widget's key, public
    pub site_key: String,
    secret: String,
    /// The frontend hostnames a token may come from, lowercase
    pub hostnames: Vec<String>,
}

/// Hand-written so the secret never reaches a log line through `{:?}`
impl std::fmt::Debug for Turnstile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Turnstile")
            .field("site_key", &self.site_key)
            .field("hostnames", &self.hostnames)
            .finish_non_exhaustive()
    }
}

/// The settings the variables `var` reads name (`TURNSTILE_SITE_KEY`, `TURNSTILE_SECRET`,
/// `TURNSTILE_HOSTNAMES`), the hostnames defaulting to `app_base_url`'s host; `None` (off) unless
/// both keys are set
pub fn from_vars(var: impl Fn(&str) -> Option<String>, app_base_url: &str) -> Option<Turnstile> {
    let get = |name: &str| var(name).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    let (site_key, secret) = (get("TURNSTILE_SITE_KEY")?, get("TURNSTILE_SECRET")?);
    let mut hostnames: Vec<String> = get("TURNSTILE_HOSTNAMES")
        .map(|h| h.split(',').map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()).collect())
        .unwrap_or_default();
    if hostnames.is_empty() {
        hostnames.extend(host_of(app_base_url));
    }
    Some(Turnstile { site_key, secret, hostnames })
}

/// The host of a URL, lowercase
pub fn host_of(url: &str) -> Option<String> {
    reqwest::Url::parse(url.trim()).ok()?.host_str().map(|h| h.to_ascii_lowercase()).filter(|h| !h.is_empty())
}

/// The site's settings, read from the environment once
pub fn settings(app_base_url: &str) -> Option<&'static Turnstile> {
    static SETTINGS: OnceLock<Option<Turnstile>> = OnceLock::new();
    SETTINGS
        .get_or_init(|| {
            let t = from_vars(|n| std::env::var(n).ok(), app_base_url);
            match &t {
                Some(t) if t.hostnames.is_empty() => {
                    tracing::error!("turnstile: no hostname (TURNSTILE_HOSTNAMES, APP_BASE_URL): every check refused")
                }
                Some(t) => tracing::info!(hostnames = ?t.hostnames, "turnstile on"),
                None => {}
            }
            t
        })
        .as_ref()
}

/// A token as the widget sends it: not empty, not longer than [`MAX_TOKEN`]
pub fn token_of(token: Option<&str>) -> Option<&str> {
    token.map(str::trim).filter(|t| !t.is_empty() && t.len() <= MAX_TOKEN)
}

/// Siteverify's answer taken: `success`, the surface's `action` and one of the site's `hostnames`;
/// `Err` says what was missing
pub fn verdict(answer: &serde_json::Value, action: &str, hostnames: &[String]) -> Result<(), &'static str> {
    if answer.get("success").and_then(|v| v.as_bool()) != Some(true) {
        return Err("not success");
    }
    if answer.get("action").and_then(|v| v.as_str()) != Some(action) {
        return Err("another action");
    }
    let host = answer.get("hostname").and_then(|v| v.as_str()).unwrap_or("").to_ascii_lowercase();
    if host.is_empty() || !hostnames.iter().any(|h| *h == host) {
        return Err("another hostname");
    }
    Ok(())
}

fn http() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("build reqwest client")
    })
}

/// One Siteverify of `token` from `ip`
async fn siteverify(t: &Turnstile, token: &str, ip: Option<&str>) -> anyhow::Result<serde_json::Value> {
    let mut form = vec![("secret", t.secret.as_str()), ("response", token)];
    if let Some(ip) = ip.filter(|ip| !ip.is_empty()) {
        form.push(("remoteip", ip));
    }
    let r = http().post(SITEVERIFY).form(&form).send().await?;
    if !r.status().is_success() {
        anyhow::bail!("siteverify {}", r.status());
    }
    Ok(r.json::<serde_json::Value>().await?)
}

/// The bot check of one request of the surface `action`: `Err` why it is refused
pub async fn check(t: &Turnstile, token: Option<&str>, action: &str, ip: Option<&str>) -> Result<(), &'static str> {
    let Some(token) = token_of(token) else {
        return Err("no token");
    };
    if t.hostnames.is_empty() {
        return Err("no hostname set");
    }
    match siteverify(t, token, ip).await {
        Ok(answer) => verdict(&answer, action, &t.hostnames),
        Err(e) => {
            tracing::warn!(%e, "turnstile: siteverify failed, refused");
            Err("siteverify failed")
        }
    }
}

#[cfg(test)]
#[path = "turnstile_test.rs"]
mod turnstile_test;
