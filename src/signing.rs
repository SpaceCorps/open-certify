//! Ed25519 signing of credentials as compact JWS ("VC-JWT", alg EdDSA).

use std::{fs, path::Path};

use anyhow::{anyhow, Context, Result};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::RngCore;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::config::Config;

pub struct Keys {
    signing: SigningKey,
    verifying: VerifyingKey,
    /// Key id: base64url of the first 12 bytes of SHA-256(public key).
    pub kid: String,
    jwks_url: String,
}

#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    #[error("malformed token: {0}")]
    Malformed(&'static str),
    #[error("unsupported algorithm (expected EdDSA)")]
    UnsupportedAlg,
    #[error("signed with an unknown key")]
    UnknownKey,
    #[error("signature does not match")]
    BadSignature,
}

fn decode_seed(s: &str) -> Result<[u8; 32]> {
    let s = s.trim();
    let bytes = URL_SAFE_NO_PAD
        .decode(s)
        .or_else(|_| STANDARD.decode(s))
        .context("signing key is not valid base64")?;
    bytes
        .try_into()
        .map_err(|_| anyhow!("signing key must decode to exactly 32 bytes"))
}

fn load_or_create(path: &Path) -> Result<[u8; 32]> {
    if path.exists() {
        let s = fs::read_to_string(path)?;
        return decode_seed(&s).with_context(|| format!("reading {}", path.display()));
    }
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    fs::write(path, URL_SAFE_NO_PAD.encode(seed))
        .with_context(|| format!("writing {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    tracing::warn!(
        path = %path.display(),
        "generated a new signing key; back it up (or move it to SIGNING_KEY): \
         losing it makes every issued certificate unverifiable"
    );
    Ok(seed)
}

fn decode_json(part: &str) -> Option<Value> {
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).ok()?).ok()
}

impl Keys {
    pub fn load(cfg: &Config) -> Result<Self> {
        let seed = match &cfg.signing_key {
            Some(s) => decode_seed(s).context("SIGNING_KEY")?,
            None => load_or_create(&cfg.data_dir.join("signing.key"))?,
        };
        let signing = SigningKey::from_bytes(&seed);
        let verifying = signing.verifying_key();
        let digest = Sha256::digest(verifying.as_bytes());
        Ok(Self {
            signing,
            verifying,
            kid: URL_SAFE_NO_PAD.encode(&digest[..12]),
            jwks_url: format!("{}/.well-known/jwks.json", cfg.public_url),
        })
    }

    pub fn jwks(&self) -> Value {
        json!({ "keys": [{
            "kty": "OKP",
            "crv": "Ed25519",
            "x": URL_SAFE_NO_PAD.encode(self.verifying.as_bytes()),
            "kid": self.kid,
            "alg": "EdDSA",
            "use": "sig",
        }]})
    }

    /// Signs `payload` (the credential itself, per VC-JOSE) as a compact JWS.
    pub fn sign(&self, payload: &Value) -> String {
        let header = json!({
            "alg": "EdDSA",
            "typ": "vc+jwt",
            "kid": format!("{}#{}", self.jwks_url, self.kid),
        });
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header serializes")),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).expect("payload serializes")),
        );
        let sig = self.signing.sign(input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
    }

    /// Checks the signature and returns the decoded payload.
    pub fn verify(&self, jws: &str) -> Result<Value, VerifyError> {
        let jws = jws.trim();
        let mut parts = jws.split('.');
        let (Some(h), Some(p), Some(s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(VerifyError::Malformed("expected three dot-separated parts"));
        };
        let header = decode_json(h).ok_or(VerifyError::Malformed("header"))?;
        if header["alg"] != "EdDSA" {
            return Err(VerifyError::UnsupportedAlg);
        }
        let kid = header["kid"].as_str().unwrap_or_default();
        if kid.rsplit('#').next() != Some(self.kid.as_str()) {
            return Err(VerifyError::UnknownKey);
        }
        let sig_bytes = URL_SAFE_NO_PAD
            .decode(s)
            .map_err(|_| VerifyError::Malformed("signature encoding"))?;
        let sig = Signature::from_slice(&sig_bytes)
            .map_err(|_| VerifyError::Malformed("signature length"))?;
        let signed = &jws[..h.len() + 1 + p.len()];
        self.verifying
            .verify_strict(signed.as_bytes(), &sig)
            .map_err(|_| VerifyError::BadSignature)?;
        decode_json(p).ok_or(VerifyError::Malformed("payload"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_roundtrip() {
        let keys = Keys::load(&Config::for_tests()).unwrap();
        let payload = json!({"id": "x", "name": "OBOP Developer"});
        let jws = keys.sign(&payload);
        assert_eq!(keys.verify(&jws).unwrap(), payload);
    }

    #[test]
    fn tampered_payload_is_rejected() {
        let keys = Keys::load(&Config::for_tests()).unwrap();
        let jws = keys.sign(&json!({"name": "Associate"}));
        let parts: Vec<&str> = jws.split('.').collect();
        let forged = URL_SAFE_NO_PAD.encode(br#"{"name":"Principal"}"#);
        let tampered = format!("{}.{}.{}", parts[0], forged, parts[2]);
        assert!(matches!(
            keys.verify(&tampered),
            Err(VerifyError::BadSignature)
        ));
    }

    #[test]
    fn other_key_is_rejected() {
        let mut cfg = Config::for_tests();
        let a = Keys::load(&cfg).unwrap();
        cfg.signing_key = Some(URL_SAFE_NO_PAD.encode([7u8; 32]));
        let b = Keys::load(&cfg).unwrap();
        assert!(matches!(
            b.verify(&a.sign(&json!({}))),
            Err(VerifyError::UnknownKey)
        ));
    }
}
