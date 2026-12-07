use std::{env, net::SocketAddr, path::PathBuf};

use anyhow::{bail, Context, Result};

/// Runtime configuration, read from environment variables (see README).
#[derive(Debug, Clone)]
pub struct Config {
    pub bind: SocketAddr,
    /// Public base URL, no trailing slash. Certificate URLs are built from it,
    /// and it is signed into every credential, so set it before issuing.
    pub public_url: String,
    pub data_dir: PathBuf,
    pub admin_token: Option<String>,
    pub issuer_name: String,
    pub issuer_url: Option<String>,
    pub issuer_email: Option<String>,
    /// Numeric LinkedIn company id. When set, "Add to profile" links to the
    /// company page (logo shows on the profile); otherwise only the name is sent.
    pub linkedin_org_id: Option<String>,
    pub id_prefix: String,
    pub signing_key: Option<String>,
    pub programs_file: Option<PathBuf>,
}

fn var(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let port: u16 = var("PORT")
            .map(|p| p.parse())
            .transpose()
            .context("PORT must be a number")?
            .unwrap_or(8080);
        let bind = match var("BIND") {
            Some(b) => b.parse().context("BIND must look like 0.0.0.0:8080")?,
            None => SocketAddr::from(([0, 0, 0, 0], port)),
        };
        let public_url = var("PUBLIC_URL")
            .unwrap_or_else(|| format!("http://localhost:{port}"))
            .trim_end_matches('/')
            .to_string();
        if !(public_url.starts_with("https://") || public_url.starts_with("http://")) {
            bail!("PUBLIC_URL must start with https:// or http://");
        }

        let admin_token = var("ADMIN_TOKEN");
        if admin_token.as_ref().is_some_and(|t| t.len() < 24) {
            bail!("ADMIN_TOKEN must be at least 24 characters");
        }

        let id_prefix = var("ID_PREFIX")
            .unwrap_or_else(|| "SC".into())
            .to_uppercase();
        if id_prefix.is_empty()
            || id_prefix.len() > 8
            || !id_prefix.chars().all(|c| c.is_ascii_alphanumeric())
        {
            bail!("ID_PREFIX must be 1-8 letters or digits");
        }

        let linkedin_org_id = var("LINKEDIN_ORG_ID");
        if linkedin_org_id
            .as_ref()
            .is_some_and(|id| !id.chars().all(|c| c.is_ascii_digit()))
        {
            bail!("LINKEDIN_ORG_ID must be the numeric company id");
        }

        Ok(Self {
            bind,
            public_url,
            data_dir: var("DATA_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("./data")),
            admin_token,
            issuer_name: var("ISSUER_NAME").unwrap_or_else(|| "SpaceCorps".into()),
            issuer_url: var("ISSUER_URL"),
            issuer_email: var("ISSUER_EMAIL"),
            linkedin_org_id,
            id_prefix,
            signing_key: var("SIGNING_KEY"),
            programs_file: var("PROGRAMS_FILE").map(PathBuf::from),
        })
    }

    #[cfg(test)]
    pub fn for_tests() -> Self {
        Self {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            public_url: "https://certs.example.test".into(),
            data_dir: PathBuf::from("."),
            admin_token: Some("test-admin-token-0123456789".into()),
            issuer_name: "SpaceCorps".into(),
            issuer_url: None,
            issuer_email: None,
            linkedin_org_id: None,
            id_prefix: "SC".into(),
            signing_key: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into()),
            programs_file: None,
        }
    }
}
