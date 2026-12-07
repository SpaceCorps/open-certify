//! HTTP routes: public pages, public JSON API and the admin API.

use std::{path::Path, sync::Arc};

use anyhow::Context;
use axum::{
    extract::{rejection::JsonRejection, Path as UrlPath, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use chrono::{DateTime, Months, Utc};
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tower_http::trace::TraceLayer;

use crate::{
    config::Config,
    credential::{self, ts},
    db::{Certificate, Db, DeleteProgram, Program, ProgramInput},
    html, linkedin,
    signing::Keys,
};

pub struct AppState {
    pub cfg: Config,
    pub db: Db,
    pub keys: Keys,
}

type St = State<Arc<AppState>>;

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(home))
        .route("/healthz", get(|| async { "ok" }))
        .route("/admin", get(admin_page))
        .route("/programs/{slug}", get(program_page))
        .route("/c/{id}", get(certificate_page))
        .route("/c/{id}/credential.json", get(credential_json))
        .route("/c/{id}/credential.jwt", get(credential_jwt))
        .route("/issuer", get(issuer))
        .route("/.well-known/jwks.json", get(jwks))
        .route("/api/programs", get(api_programs))
        .route(
            "/api/programs/{slug}",
            get(api_program)
                .put(api_put_program)
                .delete(api_delete_program),
        )
        .route("/api/certificates", get(api_certificates).post(api_issue))
        .route("/api/certificates/{id}", get(api_certificate))
        .route("/api/certificates/{id}/revoke", post(api_revoke))
        .route("/api/verify", post(api_verify))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

// ---------- errors ----------

pub enum AppError {
    NotFound(&'static str),
    BadRequest(String),
    Conflict(String),
    Unauthorized,
    AdminDisabled,
    Internal(anyhow::Error),
}

impl<E: Into<anyhow::Error>> From<E> for AppError {
    fn from(e: E) -> Self {
        AppError::Internal(e.into())
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (code, msg) = match self {
            AppError::NotFound(what) => (StatusCode::NOT_FOUND, format!("{what} not found")),
            AppError::BadRequest(m) => (StatusCode::BAD_REQUEST, m),
            AppError::Conflict(m) => (StatusCode::CONFLICT, m),
            AppError::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                "missing or wrong bearer token".into(),
            ),
            AppError::AdminDisabled => (
                StatusCode::SERVICE_UNAVAILABLE,
                "admin API is disabled: set ADMIN_TOKEN".into(),
            ),
            AppError::Internal(e) => {
                tracing::error!(error = ?e, "request failed");
                (StatusCode::INTERNAL_SERVER_ERROR, "internal error".into())
            }
        };
        (code, Json(json!({ "error": msg }))).into_response()
    }
}

type ApiResult<T = Json<Value>> = Result<T, AppError>;

fn bad(msg: impl Into<String>) -> AppError {
    AppError::BadRequest(msg.into())
}

// ---------- helpers ----------

fn require_admin(state: &AppState, headers: &HeaderMap) -> Result<(), AppError> {
    let Some(expected) = &state.cfg.admin_token else {
        return Err(AppError::AdminDisabled);
    };
    let got = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or_default();
    if constant_time_eq(got.trim().as_bytes(), expected.as_bytes()) {
        Ok(())
    } else {
        Err(AppError::Unauthorized)
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn valid_slug(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

fn valid_http_url(s: &str) -> bool {
    s.len() <= 2048 && url::Url::parse(s).is_ok_and(|u| matches!(u.scheme(), "https" | "http"))
}

/// Crockford base32, no I/L/O/U, so ids survive being read aloud or retyped.
fn new_certificate_id(prefix: &str) -> String {
    const ALPHABET: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let mut rng = rand::thread_rng();
    let mut part = || -> String {
        (0..4)
            .map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char)
            .collect()
    };
    format!("{prefix}-{}-{}", part(), part())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Valid,
    Expired,
    Revoked,
    InvalidSignature,
}

fn status_of(state: &AppState, c: &Certificate) -> Status {
    if c.revoked_at.is_some() {
        return Status::Revoked;
    }
    let expected_id = credential::certificate_url(&state.cfg, &c.id);
    match state.keys.verify(&c.jws) {
        Ok(payload) if payload["id"] == expected_id.as_str() => {}
        _ => return Status::InvalidSignature,
    }
    match c.expires_at {
        Some(e) if e <= Utc::now() => Status::Expired,
        _ => Status::Valid,
    }
}

fn linkedin_url(state: &AppState, p: &Program, c: &Certificate) -> String {
    linkedin::add_to_profile_url(
        &state.cfg,
        &linkedin::Cert {
            name: &p.title,
            id: &c.id,
            url: &credential::certificate_url(&state.cfg, &c.id),
            issued_at: c.issued_at,
            expires_at: c.expires_at,
        },
    )
}

fn certificate_json(state: &AppState, p: &Program, c: &Certificate, private: bool) -> Value {
    let status = status_of(state, c);
    let mut v = json!({
        "id": c.id,
        "url": credential::certificate_url(&state.cfg, &c.id),
        "program": p.slug,
        "title": p.title,
        "recipient_name": c.recipient_name,
        "evidence_url": c.evidence_url,
        "issued_at": ts(c.issued_at),
        "expires_at": c.expires_at.map(ts),
        "revoked_at": c.revoked_at.map(ts),
        "revoke_reason": c.revoke_reason,
        "status": status,
        "valid": status == Status::Valid,
        "linkedin_add_url": (status == Status::Valid).then(|| linkedin_url(state, p, c)),
        "credential": state.keys.verify(&c.jws).ok(),
        "jws": c.jws,
    });
    if private {
        v["recipient_email"] = json!(c.recipient_email);
    }
    v
}

fn load_cert(state: &AppState, id: &str) -> Result<Option<(Certificate, Program)>, AppError> {
    let id = id.trim().to_uppercase();
    let Some(c) = state.db.certificate(&id)? else {
        return Ok(None);
    };
    let p = state
        .db
        .program(&c.program_slug)?
        .context("certificate points at a missing program")?;
    Ok(Some((c, p)))
}

// ---------- public pages ----------

/// Static admin console. It holds no secrets: the token is typed into the page
/// and sent with each API call, so the page itself can be public.
async fn admin_page() -> Response {
    (
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::HeaderName::from_static("x-robots-tag"), "noindex"),
            (header::HeaderName::from_static("x-frame-options"), "DENY"),
        ],
        Html(include_str!("admin.html")),
    )
        .into_response()
}

async fn home(State(s): St) -> ApiResult<Html<String>> {
    Ok(Html(html::home(&s.cfg, &s.db.programs()?)))
}

async fn program_page(State(s): St, UrlPath(slug): UrlPath<String>) -> ApiResult<Response> {
    Ok(match s.db.program(&slug)? {
        Some(p) => Html(html::program(&s.cfg, &p)).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Html(html::not_found(&s.cfg, "certification")),
        )
            .into_response(),
    })
}

async fn certificate_page(State(s): St, UrlPath(id): UrlPath<String>) -> ApiResult<Response> {
    let Some((c, p)) = load_cert(&s, &id)? else {
        return Ok((
            StatusCode::NOT_FOUND,
            Html(html::not_found(&s.cfg, "certificate")),
        )
            .into_response());
    };
    let status = status_of(&s, &c);
    let li = (status == Status::Valid).then(|| linkedin_url(&s, &p, &c));
    Ok(Html(html::certificate(&s.cfg, &p, &c, status, li.as_deref())).into_response())
}

async fn credential_json(State(s): St, UrlPath(id): UrlPath<String>) -> ApiResult<Response> {
    let (c, _) = load_cert(&s, &id)?.ok_or(AppError::NotFound("certificate"))?;
    let payload = s
        .keys
        .verify(&c.jws)
        .map_err(|e| anyhow::anyhow!("stored credential: {e}"))?;
    Ok((
        [(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{}.json\"", c.id),
        )],
        Json(payload),
    )
        .into_response())
}

async fn credential_jwt(State(s): St, UrlPath(id): UrlPath<String>) -> ApiResult<Response> {
    let (c, _) = load_cert(&s, &id)?.ok_or(AppError::NotFound("certificate"))?;
    Ok(([(header::CONTENT_TYPE, "application/vc+jwt")], c.jws).into_response())
}

async fn issuer(State(s): St) -> Json<Value> {
    let mut p = credential::issuer(&s.cfg);
    p["@context"] = json!([
        "https://www.w3.org/ns/credentials/v2",
        "https://purl.imsglobal.org/spec/ob/v3p0/context-3.0.3.json"
    ]);
    Json(p)
}

async fn jwks(State(s): St) -> Json<Value> {
    Json(s.keys.jwks())
}

// ---------- public API ----------

async fn api_programs(State(s): St) -> ApiResult {
    Ok(Json(json!(s.db.programs()?)))
}

async fn api_program(State(s): St, UrlPath(slug): UrlPath<String>) -> ApiResult {
    let p = s.db.program(&slug)?.ok_or(AppError::NotFound("program"))?;
    Ok(Json(json!(p)))
}

async fn api_certificate(State(s): St, UrlPath(id): UrlPath<String>) -> ApiResult {
    let (c, p) = load_cert(&s, &id)?.ok_or(AppError::NotFound("certificate"))?;
    Ok(Json(certificate_json(&s, &p, &c, false)))
}

#[derive(Deserialize)]
struct VerifyReq {
    jws: String,
}

/// Verifies a credential someone handed you (e.g. a downloaded VC-JWT) and,
/// if this registry issued it, also reports revocation and expiry.
async fn api_verify(State(s): St, Json(req): Json<VerifyReq>) -> ApiResult {
    let payload = match s.keys.verify(&req.jws) {
        Ok(p) => p,
        Err(e) => {
            return Ok(Json(json!({
                "signature_valid": false,
                "status": Status::InvalidSignature,
                "valid": false,
                "error": e.to_string(),
            })))
        }
    };
    let prefix = format!("{}/c/", s.cfg.public_url);
    let registry = match payload["id"].as_str().and_then(|u| u.strip_prefix(&prefix)) {
        Some(id) => load_cert(&s, id)?,
        None => None,
    };
    let (status, valid) = match &registry {
        Some((c, _)) => {
            let st = status_of(&s, c);
            (json!(st), st == Status::Valid)
        }
        // Signed by us but unknown to this registry (e.g. restored from an old backup).
        None => (json!("unknown"), false),
    };
    Ok(Json(json!({
        "signature_valid": true,
        "status": status,
        "valid": valid,
        "credential": payload,
    })))
}

// ---------- admin API ----------

async fn api_put_program(
    State(s): St,
    headers: HeaderMap,
    UrlPath(slug): UrlPath<String>,
    body: Result<Json<ProgramInput>, JsonRejection>,
) -> ApiResult {
    require_admin(&s, &headers)?;
    let Json(input) = body.map_err(|e| bad(e.body_text()))?;
    validate_program(&slug, &input)?;
    Ok(Json(json!(s.db.upsert_program(&slug, &input)?)))
}

async fn api_delete_program(
    State(s): St,
    headers: HeaderMap,
    UrlPath(slug): UrlPath<String>,
) -> ApiResult {
    require_admin(&s, &headers)?;
    match s.db.delete_program(&slug)? {
        DeleteProgram::Deleted => Ok(Json(json!({ "deleted": slug }))),
        DeleteProgram::NotFound => Err(AppError::NotFound("program")),
        DeleteProgram::InUse(n) => Err(AppError::Conflict(format!(
            "{n} certificate(s) use this program; it is kept so their pages keep working"
        ))),
    }
}

fn validate_program(slug: &str, p: &ProgramInput) -> Result<(), AppError> {
    if !valid_slug(slug) {
        return Err(bad("slug must be 1-64 chars of a-z, 0-9 and '-'"));
    }
    if p.title.trim().is_empty() || p.title.len() > 120 {
        return Err(bad(
            "title must be 1-120 characters (LinkedIn shows it as the certification name)",
        ));
    }
    if p.description.len() > 4000 || p.criteria.len() > 8000 {
        return Err(bad("description or criteria too long"));
    }
    if p.skills.len() > 50 || p.skills.iter().any(|s| s.trim().is_empty() || s.len() > 80) {
        return Err(bad("skills: at most 50, each 1-80 characters"));
    }
    if p.validity_months == Some(0) || p.validity_months.is_some_and(|m| m > 120) {
        return Err(bad(
            "validity_months must be 1-120, or omitted for no expiry",
        ));
    }
    if p.image_url.as_deref().is_some_and(|u| !valid_http_url(u)) {
        return Err(bad("image_url must be an http(s) URL"));
    }
    Ok(())
}

#[derive(Deserialize)]
struct IssueReq {
    program: String,
    recipient_name: String,
    recipient_email: Option<String>,
    evidence_url: Option<String>,
    /// Defaults to now. Lets you backfill certificates earned earlier.
    issued_at: Option<DateTime<Utc>>,
    /// Defaults to issued_at + the program's validity_months.
    expires_at: Option<DateTime<Utc>>,
}

async fn api_issue(
    State(s): St,
    headers: HeaderMap,
    body: Result<Json<IssueReq>, JsonRejection>,
) -> ApiResult<Response> {
    require_admin(&s, &headers)?;
    let Json(req) = body.map_err(|e| bad(e.body_text()))?;
    let program =
        s.db.program(&req.program)?
            .ok_or_else(|| bad(format!("unknown program '{}'", req.program)))?;

    let name = req.recipient_name.trim();
    if name.is_empty() || name.chars().count() > 200 {
        return Err(bad("recipient_name must be 1-200 characters"));
    }
    let email = req
        .recipient_email
        .as_deref()
        .map(str::trim)
        .filter(|e| !e.is_empty());
    if email.is_some_and(|e| e.len() > 254 || !e.contains('@')) {
        return Err(bad("recipient_email is not an email address"));
    }
    let evidence = req
        .evidence_url
        .as_deref()
        .map(str::trim)
        .filter(|e| !e.is_empty());
    if evidence.is_some_and(|u| !valid_http_url(u)) {
        return Err(bad("evidence_url must be an http(s) URL"));
    }

    let issued_at = req.issued_at.unwrap_or_else(Utc::now);
    if issued_at > Utc::now() + chrono::Duration::minutes(5) {
        return Err(bad("issued_at cannot be in the future"));
    }
    let expires_at = match req.expires_at {
        Some(e) => Some(e),
        None => match program.validity_months {
            Some(m) => Some(
                issued_at
                    .checked_add_months(Months::new(m))
                    .ok_or_else(|| bad("expiry out of range"))?,
            ),
            None => None,
        },
    };
    if expires_at.is_some_and(|e| e <= issued_at) {
        return Err(bad("expires_at must be after issued_at"));
    }

    let mut id = new_certificate_id(&s.cfg.id_prefix);
    while s.db.certificate(&id)?.is_some() {
        id = new_certificate_id(&s.cfg.id_prefix);
    }

    let vc = credential::build(&credential::Issue {
        cfg: &s.cfg,
        program: &program,
        id: &id,
        recipient_name: name,
        recipient_email: email,
        evidence_url: evidence,
        issued_at,
        expires_at,
    });
    let cert = Certificate {
        id,
        program_slug: program.slug.clone(),
        recipient_name: name.to_string(),
        recipient_email: email.map(str::to_string),
        evidence_url: evidence.map(str::to_string),
        issued_at,
        expires_at,
        revoked_at: None,
        revoke_reason: None,
        jws: s.keys.sign(&vc),
    };
    s.db.insert_certificate(&cert)?;
    tracing::info!(id = %cert.id, program = %program.slug, "certificate issued");
    Ok((
        StatusCode::CREATED,
        Json(certificate_json(&s, &program, &cert, true)),
    )
        .into_response())
}

#[derive(Deserialize)]
struct ListQuery {
    program: Option<String>,
    limit: Option<u32>,
}

async fn api_certificates(
    State(s): St,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> ApiResult {
    require_admin(&s, &headers)?;
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let programs = s.db.programs()?;
    let out: Vec<Value> =
        s.db.certificates(q.program.as_deref(), limit)?
            .iter()
            .filter_map(|c| {
                let p = programs.iter().find(|p| p.slug == c.program_slug)?;
                let mut v = certificate_json(&s, p, c, true);
                // Keep list responses small.
                v.as_object_mut()?
                    .retain(|k, _| k != "credential" && k != "jws");
                Some(v)
            })
            .collect();
    Ok(Json(json!(out)))
}

#[derive(Deserialize, Default)]
struct RevokeReq {
    reason: Option<String>,
}

async fn api_revoke(
    State(s): St,
    headers: HeaderMap,
    UrlPath(id): UrlPath<String>,
    body: Option<Json<RevokeReq>>,
) -> ApiResult {
    require_admin(&s, &headers)?;
    let reason = body.map(|Json(b)| b).unwrap_or_default().reason;
    if reason.as_ref().is_some_and(|r| r.len() > 500) {
        return Err(bad("reason too long"));
    }
    let id = id.trim().to_uppercase();
    if !s.db.revoke(&id, reason.as_deref())? {
        return Err(AppError::NotFound("certificate"));
    }
    tracing::info!(%id, "certificate revoked");
    let (c, p) = load_cert(&s, &id)?.ok_or(AppError::NotFound("certificate"))?;
    Ok(Json(certificate_json(&s, &p, &c, true)))
}

// ---------- seeding ----------

#[derive(Deserialize)]
struct SeedProgram {
    slug: String,
    #[serde(flatten)]
    input: ProgramInput,
}

/// Loads programs from a JSON file (array of programs) and upserts them, so
/// program definitions can live in git next to the deployment.
pub fn seed_programs(db: &Db, path: &Path) -> anyhow::Result<usize> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let items: Vec<SeedProgram> =
        serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
    for item in &items {
        validate_program(&item.slug, &item.input).map_err(|e| match e {
            AppError::BadRequest(m) => anyhow::anyhow!("program '{}': {m}", item.slug),
            _ => anyhow::anyhow!("program '{}' is invalid", item.slug),
        })?;
        db.upsert_program(&item.slug, &item.input)?;
    }
    Ok(items.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_readable() {
        let id = new_certificate_id("SC");
        assert_eq!(id.len(), 12);
        assert!(id.starts_with("SC-"));
        assert!(!id.contains(['I', 'L', 'O', 'U']));
    }

    #[test]
    fn slugs() {
        assert!(valid_slug("obop-developer"));
        assert!(!valid_slug("OBOP"));
        assert!(!valid_slug("-x"));
        assert!(!valid_slug(""));
    }

    #[test]
    fn issued_certificate_verifies_then_revokes() {
        let cfg = Config::for_tests();
        let keys = Keys::load(&cfg).unwrap();
        let db = Db::memory().unwrap();
        let program = db
            .upsert_program(
                "obop-developer",
                &ProgramInput {
                    title: "OBOP Developer".into(),
                    description: String::new(),
                    skills: vec!["Rust".into()],
                    criteria: String::new(),
                    validity_months: Some(24),
                    image_url: None,
                },
            )
            .unwrap();
        let state = AppState { cfg, db, keys };
        let now = Utc::now();
        let vc = credential::build(&credential::Issue {
            cfg: &state.cfg,
            program: &program,
            id: "SC-TEST-0001",
            recipient_name: "Ada",
            recipient_email: Some("ada@example.test"),
            evidence_url: None,
            issued_at: now,
            expires_at: None,
        });
        let cert = Certificate {
            id: "SC-TEST-0001".into(),
            program_slug: program.slug.clone(),
            recipient_name: "Ada".into(),
            recipient_email: Some("ada@example.test".into()),
            evidence_url: None,
            issued_at: now,
            expires_at: None,
            revoked_at: None,
            revoke_reason: None,
            jws: state.keys.sign(&vc),
        };
        state.db.insert_certificate(&cert).unwrap();
        let stored = state.db.certificate("SC-TEST-0001").unwrap().unwrap();
        assert_eq!(status_of(&state, &stored), Status::Valid);
        // The email is only present as a salted hash.
        assert!(!stored.jws.contains("ada@"));
        assert!(!serde_json::to_string(&vc).unwrap().contains("ada@"));

        assert!(state.db.revoke("SC-TEST-0001", Some("test")).unwrap());
        let revoked = state.db.certificate("SC-TEST-0001").unwrap().unwrap();
        assert_eq!(status_of(&state, &revoked), Status::Revoked);
    }
}
