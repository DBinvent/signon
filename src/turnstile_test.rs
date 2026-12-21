// Copyright (c) 2024 Vladimir Krinitsyn (DBinvent.com)
//! [turnstile] the settings, the token's shape and Siteverify's answer

use super::*;
use serde_json::json;

fn vars<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
    move |n| pairs.iter().find(|(k, _)| *k == n).map(|(_, v)| v.to_string())
}

/// off unless both keys are set; the hostnames from the variable, else the site's own host
#[test]
fn turnstile_is_off_unless_both_keys_are_set() {
    assert!(from_vars(vars(&[("TURNSTILE_SITE_KEY", "0x4A")]), "https://dash.example.com").is_none());
    assert!(from_vars(vars(&[("TURNSTILE_SECRET", "s")]), "https://dash.example.com").is_none());
    assert!(from_vars(vars(&[("TURNSTILE_SITE_KEY", " "), ("TURNSTILE_SECRET", "s")]), "https://d.example.com").is_none());
    let t = from_vars(vars(&[("TURNSTILE_SITE_KEY", "0x4A"), ("TURNSTILE_SECRET", "s")]), "https://Dash.Example.com/").unwrap();
    assert_eq!((t.site_key.as_str(), t.hostnames.clone()), ("0x4A", vec!["dash.example.com".to_string()]));
    let t = from_vars(vars(&[("TURNSTILE_SITE_KEY", "0x4A"), ("TURNSTILE_SECRET", "s"),
        ("TURNSTILE_HOSTNAMES", " a.example.com, B.example.com ,")]), "https://dash.example.com").unwrap();
    assert_eq!(t.hostnames, vec!["a.example.com".to_string(), "b.example.com".to_string()]);
    assert!(!format!("{t:?}").contains("\"s\""), "the secret is not in a log line");
}

/// a token: not empty, not past 2048 characters
#[test]
fn a_token_is_not_empty_nor_too_long() {
    assert_eq!(token_of(Some(" abc ")), Some("abc"));
    assert_eq!(token_of(Some("")), None);
    assert_eq!(token_of(None), None);
    assert_eq!(token_of(Some(&"x".repeat(MAX_TOKEN))).map(str::len), Some(MAX_TOKEN));
    assert_eq!(token_of(Some(&"x".repeat(MAX_TOKEN + 1))), None);
}

/// taken: success, the surface's action, one of the site's hostnames - nothing less
#[test]
fn siteverify_needs_success_the_action_and_the_hostname() {
    let hosts = vec!["dash.example.com".to_string()];
    let ok = json!({"success": true, "action": "signup", "hostname": "dash.example.com"});
    assert_eq!(verdict(&ok, SIGNUP, &hosts), Ok(()));
    assert_eq!(verdict(&json!({"success": true, "action": "signup", "hostname": "DASH.example.com"}), SIGNUP, &hosts), Ok(()));
    assert_eq!(verdict(&ok, LOGIN, &hosts), Err("another action"), "a sign-up's token does not sign in");
    assert_eq!(verdict(&json!({"success": false, "action": "signup", "hostname": "dash.example.com"}), SIGNUP, &hosts), Err("not success"));
    assert_eq!(verdict(&json!({"success": "true", "action": "signup", "hostname": "dash.example.com"}), SIGNUP, &hosts), Err("not success"));
    assert_eq!(verdict(&json!({"success": true, "action": "signup", "hostname": "localhost"}), SIGNUP, &hosts), Err("another hostname"));
    assert_eq!(verdict(&json!({"success": true, "action": "signup"}), SIGNUP, &hosts), Err("another hostname"));
    assert_eq!(verdict(&json!({"success": true, "action": "signup", "hostname": "dash.example.com"}), SIGNUP, &[]), Err("another hostname"));
    assert_eq!(verdict(&json!(null), SIGNUP, &hosts), Err("not success"));
}

/// no token, or no hostname to take one from: refused without a call to Cloudflare
#[tokio::test]
async fn a_request_without_a_token_is_refused() {
    let t = from_vars(vars(&[("TURNSTILE_SITE_KEY", "k"), ("TURNSTILE_SECRET", "s")]), "https://dash.example.com").unwrap();
    assert_eq!(check(&t, None, SIGNUP, None).await, Err("no token"));
    assert_eq!(check(&t, Some(""), LOGIN, None).await, Err("no token"));
    let none = Turnstile { hostnames: vec![], ..t };
    assert_eq!(check(&none, Some("tok"), RESET, None).await, Err("no hostname set"));
}

/// [turnstile] review 2026-12-21: the typed address of a Steam sign-in has a surface of its own
#[test]
fn the_typed_address_is_its_own_surface() {
    let hosts = vec!["dash.example.com".to_string()];
    let ok = json!({"success": true, "action": "confirm", "hostname": "dash.example.com"});
    assert_eq!(verdict(&ok, CONFIRM, &hosts), Ok(()));
    assert_eq!(verdict(&ok, SIGNUP, &hosts), Err("another action"));
    let all = [SIGNUP, LOGIN, RESET, CONFIRM];
    assert_eq!(all.iter().collect::<std::collections::HashSet<_>>().len(), 4);
    assert!(all.iter().all(|a| a.len() <= 32 && a.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')));
}
