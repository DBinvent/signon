// Copyright (c) 2024 Vladimir Krinitsyn (DBinvent.com)
//! [es256] The key a token is signed and checked with (yt-cluster secrets.md A5, R13).
//!
//! An EC P-256 private key in PEM (PKCS#8, `BEGIN PRIVATE KEY`) signs ES256: whoever checks a token
//! holds only the public key (`BEGIN PUBLIC KEY`) and cannot make one. Any other bytes are an HS256
//! secret, as before - shared by signer and checker, so a checker could sign. The algorithm is the
//! key's, never the token's: a token whose header names another is refused.

use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey};

fn pem(key: &[u8]) -> Option<&str> {
    std::str::from_utf8(key).ok().map(str::trim).filter(|t| t.starts_with("-----BEGIN "))
}

/// The algorithm and the key to sign with: ES256 for an EC private key's PEM, HS256 for a secret
pub(crate) fn signing_key(key: &[u8], what: &str) -> anyhow::Result<(Algorithm, EncodingKey)> {
    if key.is_empty() {
        anyhow::bail!("{what}: empty");
    }
    match pem(key) {
        Some(text) => {
            let k = EncodingKey::from_ec_pem(text.as_bytes())
                .map_err(|e| anyhow::anyhow!("{what}: not an EC P-256 private key in PKCS#8 PEM: {e}"))?;
            Ok((Algorithm::ES256, k))
        }
        None => Ok((Algorithm::HS256, EncodingKey::from_secret(key).map_err(|e| anyhow::anyhow!("{what}: {e}"))?)),
    }
}

/// The algorithm and the key to check with: ES256 for an EC public key's PEM - or a private one's,
/// by its public part - HS256 for a secret
pub(crate) fn checking_key(key: &[u8], what: &str) -> anyhow::Result<(Algorithm, DecodingKey)> {
    if key.is_empty() {
        anyhow::bail!("{what}: empty");
    }
    let Some(text) = pem(key) else {
        return Ok((Algorithm::HS256, DecodingKey::from_secret(key).map_err(|e| anyhow::anyhow!("{what}: {e}"))?));
    };
    let public = if text.contains("PRIVATE KEY") {
        use p256::pkcs8::{DecodePrivateKey, EncodePublicKey, LineEnding};
        let sk = p256::SecretKey::from_pkcs8_pem(text).map_err(|e| anyhow::anyhow!("{what}: not an EC P-256 private key: {e}"))?;
        sk.public_key().to_public_key_pem(LineEnding::LF).map_err(|e| anyhow::anyhow!("{what}: {e}"))?
    } else {
        text.to_string()
    };
    let k = DecodingKey::from_ec_pem(public.as_bytes()).map_err(|e| anyhow::anyhow!("{what}: not an EC P-256 public key in PEM: {e}"))?;
    Ok((Algorithm::ES256, k))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// a throwaway P-256 key pair, for these tests only - made here from a fixed scalar, so no key
    /// text is in the repository (its trivy secret scan refuses one): the private key's PKCS#8 PEM
    /// and the public key's
    fn pair() -> (String, String) {
        use p256::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
        let sk = p256::SecretKey::from_slice(&[0x11u8; 32]).unwrap();
        (sk.to_pkcs8_pem(LineEnding::LF).unwrap().to_string(), sk.public_key().to_public_key_pem(LineEnding::LF).unwrap())
    }

    #[derive(serde::Serialize, serde::Deserialize)]
    struct C { sub: String, exp: i64 }

    fn token(key: &[u8]) -> String {
        crate::jwt_backend();
        let (alg, k) = signing_key(key, "t").unwrap();
        jsonwebtoken::encode(&jsonwebtoken::Header::new(alg), &C { sub: "x".into(), exp: chrono::Utc::now().timestamp() + 60 }, &k).unwrap()
    }
    fn check(key: &[u8], t: &str) -> bool {
        crate::jwt_backend();
        let (alg, k) = checking_key(key, "t").unwrap();
        jsonwebtoken::decode::<C>(t, &k, &jsonwebtoken::Validation::new(alg)).is_ok()
    }

    /// [es256] a PEM key signs ES256, checked by the public key alone - or the private's public part;
    /// a secret stays HS256; neither takes the other's token
    #[test]
    fn a_pem_key_signs_es256_and_its_public_key_checks_it() {
        let (private, public) = pair();
        let es = token(private.as_bytes());
        assert!(es.split('.').next().is_some_and(|h| h.len() > 10));
        assert_eq!(signing_key(private.as_bytes(), "t").unwrap().0, Algorithm::ES256);
        assert!(check(public.as_bytes(), &es), "the public key checks it");
        assert!(check(private.as_bytes(), &es), "the private key's public part checks it");
        let hs = token(b"a shared secret");
        assert!(check(b"a shared secret", &hs));
        assert!(!check(public.as_bytes(), &hs), "an HS256 token is not taken where ES256 is checked");
        assert!(!check(b"a shared secret", &es), "nor an ES256 one where HS256 is");
        assert!(signing_key(public.as_bytes(), "t").is_err(), "a public key signs nothing");
        assert!(signing_key(b"", "t").is_err() && checking_key(b"", "t").is_err());
    }
}
