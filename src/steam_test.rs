// Copyright (c) 2024 Vladimir Krinitsyn (DBinvent.com)
//! [steam] the way to Steam, the assertion's checks and Steam's answers

use super::*;
use serde_json::json;

const CB: &str = "https://dash.example.com/api/account/oauth/steam/callback";

/// a callback query as Steam sends it, for the state `st`
fn assertion(st: &str, id: &str) -> String {
    let rt = return_to(CB, st);
    let enc = |s: &str| urlencoding::encode(s).into_owned();
    format!(
        "state={st}&openid.ns={}&openid.mode=id_res&openid.op_endpoint={}&openid.claimed_id={}&openid.identity={}\
         &openid.return_to={}&openid.response_nonce=2026-12-21T18%3A00%3A00Zabc&openid.assoc_handle=1234567890\
         &openid.signed=signed%2Cop_endpoint%2Cclaimed_id%2Cidentity%2Creturn_to%2Cresponse_nonce%2Cassoc_handle&openid.sig=c2ln",
        enc(NS), enc(OP_ENDPOINT), enc(&format!("{CLAIMED_PREFIX}{id}")), enc(&format!("{CLAIMED_PREFIX}{id}")), enc(&rt)
    )
}

/// the browser goes to Steam with this flow's return_to and the site's realm
#[test]
fn the_way_to_steam_carries_the_state() {
    let rt = return_to(CB, "s t");
    assert_eq!(rt, format!("{CB}?state=s%20t"));
    assert_eq!(return_to("https://x.example.com/cb?a=1", "s"), "https://x.example.com/cb?a=1&state=s");
    assert_eq!(realm(CB), "https://dash.example.com");
    let u = authorize_url(OP_ENDPOINT, &rt, &realm(CB));
    assert!(u.starts_with("https://steamcommunity.com/openid/login?openid.ns=http%3A%2F%2Fspecs.openid.net%2Fauth%2F2.0"));
    assert!(u.contains("openid.mode=checkid_setup"));
    assert!(u.contains(&format!("openid.return_to={}", urlencoding::encode(&rt))));
    assert!(u.contains("openid.realm=https%3A%2F%2Fdash.example.com"));
    assert!(u.contains("openid.claimed_id=http%3A%2F%2Fspecs.openid.net%2Fauth%2F2.0%2Fidentifier_select"));
}

/// a good assertion gives its SteamID64
#[test]
fn an_assertion_gives_its_steam_id() {
    let f = openid_fields(&assertion("st1", "76561197960287930")).unwrap();
    assert!(!f.contains_key("state"), "only the openid fields");
    assert_eq!(claimed_id(&f, &return_to(CB, "st1")), Ok("76561197960287930".to_string()));
}

/// each check: another flow's return_to, another endpoint, an id not Steam's, a field not signed,
/// a cancel, a field given twice
#[test]
fn an_assertion_not_for_this_flow_is_refused() {
    let good = assertion("st1", "76561197960287930");
    let rt = return_to(CB, "st1");
    let f = |q: &str| openid_fields(q).unwrap();
    assert_eq!(claimed_id(&f(&good), &return_to(CB, "other")), Err("another return_to"));
    let other_op = good.replace(&urlencoding::encode(OP_ENDPOINT).into_owned(), "https%3A%2F%2Fevil.example.com%2Fopenid%2Flogin");
    assert_eq!(claimed_id(&f(&other_op), &rt), Err("another endpoint"));
    assert_eq!(claimed_id(&f(&assertion("st1", "7656119796028793")), &rt), Err("not a SteamID64"));
    assert_eq!(claimed_id(&f(&assertion("st1", "7656119796028793x")), &rt), Err("not a SteamID64"));
    let unsigned = good.replace("%2Creturn_to", "");
    assert_eq!(claimed_id(&f(&unsigned), &rt), Err("not signed"));
    let nosig = good.replace("&openid.sig=c2ln", "");
    assert_eq!(claimed_id(&f(&nosig), &rt), Err("not signed"));
    let identity = good.replacen("76561197960287930", "76561197960287931", 1);
    assert_eq!(claimed_id(&f(&identity), &rt), Err("claimed id and identity differ"));
    assert_eq!(claimed_id(&f(&good.replace("mode=id_res", "mode=cancel")), &rt), Err("cancelled at Steam"));
    assert_eq!(claimed_id(&f(&good.replace("mode=id_res", "mode=setup_needed")), &rt), Err("not an assertion"));
    assert_eq!(openid_fields(&format!("{good}&openid.claimed_id=x")), Err("a field given twice"));
}

/// Steam's own check: the same fields, check_authentication the mode; its answer read by line
#[test]
fn steam_checks_its_own_assertion() {
    let f = openid_fields(&assertion("st1", "76561197960287930")).unwrap();
    let form = check_form(&f);
    assert!(form.contains(&("openid.mode".into(), "check_authentication".into())));
    assert!(!form.iter().any(|(k, v)| k == "openid.mode" && v == "id_res"));
    assert!(form.contains(&("openid.sig".into(), "c2ln".into())));
    assert_eq!(form.len(), f.len(), "every field once, the mode replaced");
    assert!(is_valid("ns:http://specs.openid.net/auth/2.0\nis_valid:true\n"));
    assert!(!is_valid("ns:http://specs.openid.net/auth/2.0\nis_valid:false\n"));
    assert!(!is_valid("is_valid:truex"));
    assert!(!is_valid(""));
}

/// the persona name of the SteamID asked for, or none
#[test]
fn the_persona_name_is_the_ids() {
    let a = json!({"response": {"players": [
        {"steamid": "1", "personaname": "other"},
        {"steamid": "76561197960287930", "personaname": " Rabscuttle "}]}});
    assert_eq!(persona_name(&a, "76561197960287930"), Some("Rabscuttle".to_string()));
    assert_eq!(persona_name(&a, "2"), None);
    assert_eq!(persona_name(&json!({"response": {"players": [{"steamid": "1", "personaname": ""}]}}), "1"), None);
    assert_eq!(persona_name(&json!({}), "1"), None);
}

/// [steam] on with a Web API key or OAUTH_STEAM_ENABLED=1 only: no client id of its own, its way
/// to Steam an OpenID request with the flow's state, never a code exchange
#[test]
fn steam_is_configured_without_a_client_id() {
    use crate::oauth::{ClientSecret, Configured, ProfileShape};
    let c = Configured::new("steam", "steam", ClientSecret::Static(String::new()), CB).expect("steam without a key");
    assert_eq!(c.provider.shape, ProfileShape::Steam);
    assert!(!c.provider.asserts_email_verification(), "no email: the mailed code");
    let u = c.authorize_url("st9", "challenge", "nonce");
    assert!(u.starts_with(OP_ENDPOINT));
    assert!(u.contains(&urlencoding::encode(&return_to(CB, "st9")).into_owned()));
    assert!(!u.contains("challenge") && !u.contains("client_id"), "no PKCE, no client id: OpenID 2.0");
    assert!(Configured::new("steam", "", ClientSecret::Static("k".into()), CB).is_none(), "an id is still needed");
}

/// [steam] review 2026-12-21: a persona name loses its control characters; the flow's cookie lives as
/// long as the state
#[test]
fn a_persona_name_is_plain_text() {
    let a = json!({"response": {"players": [{"steamid": "1", "personaname": "a\u{0}b\nc\u{7}"}]}});
    assert_eq!(persona_name(&a, "1"), Some("abc".to_string()));
    let only = json!({"response": {"players": [{"steamid": "1", "personaname": "\n\t"}]}});
    assert_eq!(persona_name(&only, "1"), None);
    assert_eq!(FLOW_COOKIE_MIN, 15);
    assert!(FLOW_COOKIE.starts_with("signon_"));
}
