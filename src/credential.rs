//! Builds Open Badges 3.0 credentials (W3C Verifiable Credentials 2.0 data model).

use chrono::{DateTime, SecondsFormat, Utc};
use rand::RngCore;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{config::Config, db::Program};

pub fn ts(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

pub fn certificate_url(cfg: &Config, id: &str) -> String {
    format!("{}/c/{id}", cfg.public_url)
}

pub fn issuer(cfg: &Config) -> Value {
    let mut p = json!({
        "id": format!("{}/issuer", cfg.public_url),
        "type": ["Profile"],
        "name": cfg.issuer_name,
    });
    if let Some(url) = &cfg.issuer_url {
        p["url"] = json!(url);
    }
    if let Some(email) = &cfg.issuer_email {
        p["email"] = json!(email);
    }
    p
}

pub fn achievement(cfg: &Config, program: &Program) -> Value {
    let mut a = json!({
        "id": format!("{}/programs/{}", cfg.public_url, program.slug),
        "type": ["Achievement"],
        "achievementType": "Certificate",
        "name": program.title,
        "description": program.description,
        "criteria": { "narrative": program.criteria },
        "tag": program.skills,
        "creator": issuer(cfg),
    });
    if let Some(img) = &program.image_url {
        a["image"] = json!({ "id": img, "type": "Image" });
    }
    a
}

pub struct Issue<'a> {
    pub cfg: &'a Config,
    pub program: &'a Program,
    pub id: &'a str,
    pub recipient_name: &'a str,
    pub recipient_email: Option<&'a str>,
    pub evidence_url: Option<&'a str>,
    pub issued_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
}

pub fn build(i: &Issue) -> Value {
    let mut subject = json!({
        "type": ["AchievementSubject"],
        "name": i.recipient_name,
        "achievement": achievement(i.cfg, i.program),
    });
    if let Some(email) = i.recipient_email {
        // Salted hash: lets the holder prove the badge is theirs without
        // publishing their email address on the verification page.
        let mut salt = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        let salt: String = salt.iter().map(|b| format!("{b:02x}")).collect();
        let hash = Sha256::digest(format!("{}{salt}", email.trim().to_lowercase()));
        subject["identifier"] = json!([{
            "type": "IdentityObject",
            "identityType": "emailAddress",
            "hashed": true,
            "identityHash": format!("sha256${hash:x}"),
            "salt": salt,
        }]);
    }

    let mut vc = json!({
        "@context": [
            "https://www.w3.org/ns/credentials/v2",
            "https://purl.imsglobal.org/spec/ob/v3p0/context-3.0.3.json"
        ],
        "id": certificate_url(i.cfg, i.id),
        "type": ["VerifiableCredential", "OpenBadgeCredential"],
        "issuer": issuer(i.cfg),
        "validFrom": ts(i.issued_at),
        "name": i.program.title,
        "credentialSubject": subject,
    });
    if let Some(exp) = i.expires_at {
        vc["validUntil"] = json!(ts(exp));
    }
    if let Some(url) = i.evidence_url {
        vc["evidence"] = json!([{ "id": url, "type": ["Evidence"] }]);
    }
    vc
}
