// Copyright (c) 2024 Vladimir Krinitsyn (DBinvent.com)
//! [code-hash] A mailed code and a PKCE verifier are kept as nothing a reader of the tables could
//! use (yt-cluster secrets.md V4, V5), under the host's data key ([`crate::config::Config::data_key`]):
//!
//! - **A mailed code** is stored as `HMAC-SHA256(data key, H1)`, where `H1` is the client's hash of
//!   it, `SHA-256("signon-code/1|" + salt + "|" + code)` - the salt the address for a verification
//!   code, the pending identity's token hash (`sha256` hex of its token) for a sign-in's. A client
//!   may send `H1` itself (`code_hash`) and never the code; one that sends the code has the server
//!   make the same `H1`. The stored value is compared in the guarded UPDATE that spends the code, as
//!   the code was. A key is needed: a code is one of 1,000,000, and an unkeyed hash of it is undone
//!   by trying them all.
//! - **A PKCE verifier** is `base64url(HMAC-SHA256(data key, "signon-pkce/1|" + state))`, made again
//!   at the callback from the state the provider hands back: nothing is stored.
//!
//! Without a data key both still work - the code kept as its unkeyed client hash, which a reader of
//! the table undoes by trying the million codes, and the verifier stored as it is - and that is said
//! once in the log: the host sets the key to keep neither (secrets.md, "From its host").

use sha2::{Digest, Sha256};

/// The host's data key: 32 bytes or more, from the host's own store (in YT, skv). Never printed.
#[derive(Clone)]
pub struct DataKey(pub(crate) zeroize::Zeroizing<Vec<u8>>);

impl DataKey {
    pub fn new(key: impl Into<Vec<u8>>) -> Self {
        DataKey(zeroize::Zeroizing::new(key.into()))
    }
}

impl std::fmt::Debug for DataKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DataKey(<redacted>)")
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

/// HMAC-SHA256 (RFC 2104)
pub(crate) fn hmac(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let (mut ipad, mut opad) = ([0x36u8; 64], [0x5cu8; 64]);
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let inner = Sha256::new().chain_update(ipad).chain_update(msg).finalize();
    Sha256::new().chain_update(opad).chain_update(inner).finalize().into()
}

/// The client's hash of a mailed code: what a client sends as `code_hash`, and what the server
/// makes of a code sent as it is. JavaScript: `hex(SHA-256("signon-code/1|" + salt + "|" + code))`
pub fn client_hash(salt: &str, code: &str) -> String {
    hex(&Sha256::digest(format!("signon-code/1|{}|{}", salt, code.trim()).as_bytes()))
}

/// What is stored for a client's hash: an HMAC under the data key - or, with no key, the client's
/// hash itself: never the code
pub(crate) fn stored(key: Option<&DataKey>, client: &str) -> String {
    let client = client.trim().to_ascii_lowercase();
    match key {
        Some(k) => hex(&hmac(&k.0, format!("signon-code-store/1|{}", client).as_bytes())),
        None => client,
    }
}

/// What a request's code stands for in the table: its `code_hash` when it sent one, else the hash of
/// its `code` - `None` for a request with neither, or a `code_hash` that is no SHA-256 hex
pub(crate) fn of_request(key: Option<&DataKey>, salt: &str, code: &str, code_hash: Option<&str>) -> Option<String> {
    match code_hash.map(str::trim).filter(|h| !h.is_empty()) {
        Some(h) if h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()) => Some(stored(key, h)),
        Some(_) => None,
        None if code.trim().is_empty() => None,
        None => Some(stored(key, &client_hash(salt, code))),
    }
}

/// [code-hash] Said once, the first time a code or a verifier is kept with no data key
pub(crate) fn warn_unkeyed(what: &str) {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| tracing::warn!(what, "signon: no data_key (Config::with_data_key) - a mailed code is kept as an \
        unkeyed hash and a PKCE verifier as it is, until the host sets one (yt-cluster secrets.md V4, V5)"));
}

/// [code-hash] The PKCE verifier of `state`, made again at the callback: 43 characters of base64url
#[cfg_attr(not(feature = "oauth"), allow(dead_code))] // the sign-in's flow is the oauth feature's
pub(crate) fn pkce_verifier(key: &DataKey, state: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hmac(&key.0, format!("signon-pkce/1|{}", state).as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [code-hash] RFC 4231 test case 2: the HMAC is the standard one
    #[test]
    fn the_hmac_is_rfc_4231s() {
        assert_eq!(hex(&hmac(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    }

    /// [code-hash] the code and the client's hash of it meet at one stored value; another code, salt
    /// or key does not; no key stores the client's hash, never the code
    #[test]
    fn a_code_and_its_client_hash_are_stored_alike() {
        let k = DataKey::new(vec![7u8; 32]);
        let h1 = client_hash("ann@example.com", "123456");
        assert_eq!(h1.len(), 64);
        let from_code = of_request(Some(&k), "ann@example.com", " 123456 ", None).unwrap();
        let from_hash = of_request(Some(&k), "ann@example.com", "", Some(&h1.to_uppercase())).unwrap();
        assert_eq!(from_code, from_hash, "the server's hash of the code is the client's");
        assert_eq!(from_code, stored(Some(&k), &h1));
        assert_ne!(from_code, of_request(Some(&k), "ann@example.com", "123457", None).unwrap(), "another code");
        assert_ne!(from_code, of_request(Some(&k), "bob@example.com", "123456", None).unwrap(), "another salt");
        assert_ne!(from_code, of_request(Some(&DataKey::new(vec![8u8; 32])), "ann@example.com", "123456", None).unwrap(), "another key");
        assert!(!from_code.contains("123456"));
        assert_eq!(of_request(None, "ann@example.com", "123456", None).unwrap(), h1, "no key: the client's hash, not the code");
        assert!(of_request(Some(&k), "a", "", None).is_none() && of_request(Some(&k), "a", "1", Some("zz")).is_none());
        assert_eq!(format!("{:?}", k), "DataKey(<redacted>)");
    }

    /// [code-hash] the PKCE verifier: the same for its state, 43 characters, another for another state
    #[test]
    fn the_pkce_verifier_is_made_again_from_its_state() {
        let k = DataKey::new(vec![1u8; 32]);
        let v = pkce_verifier(&k, "state-a");
        assert_eq!(v.len(), 43);
        assert!(v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
        assert_eq!(v, pkce_verifier(&k, "state-a"));
        assert_ne!(v, pkce_verifier(&k, "state-b"));
    }

    /// review 2026-11-26: a data key under 32 bytes is no key at all - the config runs unkeyed
    #[test]
    fn a_short_data_key_is_refused() {
        let c = crate::config::Config::new("X", "https://x.example").with_data_key(vec![1u8; 31]);
        assert!(c.data_key.is_none());
        let c = crate::config::Config::new("X", "https://x.example").with_data_key(vec![1u8; 32]);
        assert!(c.data_key.is_some());
    }
}
