// Copyright (c) 2024 Vladimir Krinitsyn (DBinvent.com)
//! [steam] Sign-in with Steam: OpenID 2.0, not OAuth2 - no client id, no code, no token.
//!
//! The browser goes to Steam's OpenID endpoint with a `return_to` of this site's callback that
//! carries the flow's single-use `state`; Steam sends it back with a signed assertion of the
//! SteamID. The assertion is checked here (its endpoint Steam's, its `return_to` this flow's, its
//! claimed id a SteamID, the fields that matter signed) and then by Steam itself
//! (`check_authentication`: Steam's answer `is_valid:true`, or no sign-in).
//!
//! Steam gives no email, so a first sign-in goes through the pending identity's mailed code, as a
//! provider that vouches for none (`routes.rs`). The name is the Steam profile's persona name, when
//! the site set a Steam Web API key (`OAUTH_STEAM_API_KEY`); `OAUTH_STEAM_ENABLED=1` turns Steam on
//! without one.

use std::collections::HashMap;

/// Steam's OpenID 2.0 endpoint
pub const OP_ENDPOINT: &str = "https://steamcommunity.com/openid/login";
/// A claimed id is this and a SteamID64
pub const CLAIMED_PREFIX: &str = "https://steamcommunity.com/openid/id/";
const NS: &str = "http://specs.openid.net/auth/2.0";
const IDENTIFIER_SELECT: &str = "http://specs.openid.net/auth/2.0/identifier_select";
/// The fields Steam must have signed for an assertion to mean anything
const SIGNED: [&str; 5] = ["op_endpoint", "claimed_id", "identity", "return_to", "response_nonce"];
/// [steam] The cookie that binds a flow to the browser that started it: Steam's assertion has no PKCE,
/// so a callback URL seen by another (a log, a shared screen) is good only in the browser that holds
/// this - its value the hash of the flow's state
pub const FLOW_COOKIE: &str = "signon_steam_flow";
/// The flow's life, as the state's
pub const FLOW_COOKIE_MIN: i64 = 15;

/// Steam's Web API: a profile's persona name
pub const SUMMARIES_URL: &str = "https://api.steampowered.com/ISteamUser/GetPlayerSummaries/v2/";

/// The callback with the flow's state, the `return_to` Steam sends the browser back to
pub fn return_to(redirect_uri: &str, state: &str) -> String {
    let sep = if redirect_uri.contains('?') { '&' } else { '?' };
    format!("{redirect_uri}{sep}state={}", urlencoding::encode(state))
}

/// The realm Steam shows ("sign in to ..."): the scheme and host of the callback
pub fn realm(redirect_uri: &str) -> String {
    match reqwest::Url::parse(redirect_uri) {
        Ok(u) => u.origin().ascii_serialization(),
        Err(_) => redirect_uri.to_string(),
    }
}

/// The browser's way to Steam
pub fn authorize_url(endpoint: &str, return_to: &str, realm: &str) -> String {
    let enc = urlencoding::encode;
    format!(
        "{endpoint}?openid.ns={}&openid.mode=checkid_setup&openid.return_to={}&openid.realm={}&openid.identity={}&openid.claimed_id={}",
        enc(NS), enc(return_to), enc(realm), enc(IDENTIFIER_SELECT), enc(IDENTIFIER_SELECT)
    )
}

/// The `openid.*` fields of a callback's query, decoded (a field given twice: refused)
pub fn openid_fields(query: &str) -> Result<HashMap<String, String>, &'static str> {
    let mut out = HashMap::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let decode = |s: &str| urlencoding::decode(&s.replace('+', " ")).map(|c| c.into_owned());
        let (Ok(k), Ok(v)) = (decode(k), decode(v)) else { return Err("bad encoding") };
        if let Some(name) = k.strip_prefix("openid.") {
            if out.insert(name.to_string(), v).is_some() {
                return Err("a field given twice");
            }
        }
    }
    Ok(out)
}

/// The SteamID an assertion claims, checked against this flow's `return_to`: Steam's endpoint,
/// `id_res`, the same claimed id and identity, a SteamID64, and the fields that matter signed
pub fn claimed_id(f: &HashMap<String, String>, expected_return_to: &str) -> Result<String, &'static str> {
    let get = |k: &str| f.get(k).map(String::as_str).unwrap_or("");
    if get("mode") != "id_res" {
        return Err(if get("mode") == "cancel" { "cancelled at Steam" } else { "not an assertion" });
    }
    if get("ns") != NS {
        return Err("not OpenID 2.0");
    }
    if get("op_endpoint") != OP_ENDPOINT {
        return Err("another endpoint");
    }
    if get("return_to") != expected_return_to {
        return Err("another return_to");
    }
    let claimed = get("claimed_id");
    if claimed != get("identity") {
        return Err("claimed id and identity differ");
    }
    let id = claimed.strip_prefix(CLAIMED_PREFIX).ok_or("not a Steam id")?;
    if id.len() != 17 || !id.bytes().all(|b| b.is_ascii_digit()) {
        return Err("not a SteamID64");
    }
    let signed: Vec<&str> = get("signed").split(',').collect();
    if !SIGNED.iter().all(|s| signed.contains(s)) || get("sig").is_empty() || get("assoc_handle").is_empty() {
        return Err("not signed");
    }
    Ok(id.to_string())
}

/// Steam's own check of the assertion: the same fields, `check_authentication` the mode
pub fn check_form(f: &HashMap<String, String>) -> Vec<(String, String)> {
    let mut form: Vec<(String, String)> = f
        .iter()
        .filter(|(k, _)| k.as_str() != "mode")
        .map(|(k, v)| (format!("openid.{k}"), v.clone()))
        .collect();
    form.push(("openid.mode".into(), "check_authentication".into()));
    form.sort();
    form
}

/// Steam's answer to [`check_form`] says the assertion is its own: a line `is_valid:true`
pub fn is_valid(answer: &str) -> bool {
    answer.lines().any(|l| l.trim() == "is_valid:true")
}

/// Steam's own check of an assertion
pub async fn verify(endpoint: &str, f: &HashMap<String, String>) -> anyhow::Result<bool> {
    let r = crate::oauth::http()
        .post(endpoint)
        .header(reqwest::header::USER_AGENT, "signon")
        .form(&check_form(f))
        .send()
        .await?;
    if !r.status().is_success() {
        anyhow::bail!("check_authentication returned {}", r.status());
    }
    Ok(is_valid(&r.text().await?))
}

/// The persona name of a SteamID in a GetPlayerSummaries answer
pub fn persona_name(answer: &serde_json::Value, steam_id: &str) -> Option<String> {
    answer["response"]["players"]
        .as_array()?
        .iter()
        .find(|p| p["steamid"].as_str() == Some(steam_id))?["personaname"]
        .as_str()
        .map(|n| n.chars().filter(|c| !c.is_control()).collect::<String>())
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty() && n.len() <= 256)
}

/// The persona name, with the site's Web API key; `None` without one or on any failure (the name is
/// a nicety, never a reason to refuse the sign-in)
pub async fn fetch_name(summaries_url: &str, api_key: &str, steam_id: &str) -> Option<String> {
    if api_key.is_empty() {
        return None;
    }
    let r = crate::oauth::http()
        .get(summaries_url)
        .query(&[("key", api_key), ("steamids", steam_id)])
        .send()
        .await
        .ok()?;
    if !r.status().is_success() {
        return None;
    }
    persona_name(&r.json::<serde_json::Value>().await.ok()?, steam_id)
}

#[cfg(test)]
#[path = "steam_test.rs"]
mod steam_test;
