//! SQLite storage: certification programs and issued certificates.

use std::{
    path::Path,
    sync::{Mutex, MutexGuard},
};

use anyhow::Result;
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension, Row};
use serde::{Deserialize, Serialize};

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS programs (
    slug            TEXT PRIMARY KEY,
    title           TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    skills          TEXT NOT NULL DEFAULT '[]',
    criteria        TEXT NOT NULL DEFAULT '',
    validity_months INTEGER,
    image_url       TEXT,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS certificates (
    id              TEXT PRIMARY KEY,
    program_slug    TEXT NOT NULL REFERENCES programs(slug),
    recipient_name  TEXT NOT NULL,
    recipient_email TEXT,
    evidence_url    TEXT,
    issued_at       TEXT NOT NULL,
    expires_at      TEXT,
    revoked_at      TEXT,
    revoke_reason   TEXT,
    jws             TEXT NOT NULL,
    created_at      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS certificates_program ON certificates(program_slug);
"#;

/// Editable fields of a program (request body of `PUT /api/programs/{slug}`).
#[derive(Debug, Clone, Deserialize)]
pub struct ProgramInput {
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub skills: Vec<String>,
    #[serde(default)]
    pub criteria: String,
    pub validity_months: Option<u32>,
    pub image_url: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Program {
    pub slug: String,
    pub title: String,
    pub description: String,
    pub skills: Vec<String>,
    pub criteria: String,
    pub validity_months: Option<u32>,
    pub image_url: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct Certificate {
    pub id: String,
    pub program_slug: String,
    pub recipient_name: String,
    pub recipient_email: Option<String>,
    pub evidence_url: Option<String>,
    pub issued_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revoke_reason: Option<String>,
    pub jws: String,
}

pub enum DeleteProgram {
    Deleted,
    NotFound,
    InUse(u32),
}

pub struct Db {
    conn: Mutex<Connection>,
}

fn program_from_row(r: &Row) -> rusqlite::Result<Program> {
    let skills: String = r.get("skills")?;
    Ok(Program {
        slug: r.get("slug")?,
        title: r.get("title")?,
        description: r.get("description")?,
        skills: serde_json::from_str(&skills).unwrap_or_default(),
        criteria: r.get("criteria")?,
        validity_months: r.get("validity_months")?,
        image_url: r.get("image_url")?,
        created_at: r.get("created_at")?,
        updated_at: r.get("updated_at")?,
    })
}

fn cert_from_row(r: &Row) -> rusqlite::Result<Certificate> {
    Ok(Certificate {
        id: r.get("id")?,
        program_slug: r.get("program_slug")?,
        recipient_name: r.get("recipient_name")?,
        recipient_email: r.get("recipient_email")?,
        evidence_url: r.get("evidence_url")?,
        issued_at: r.get("issued_at")?,
        expires_at: r.get("expires_at")?,
        revoked_at: r.get("revoked_at")?,
        revoke_reason: r.get("revoke_reason")?,
        jws: r.get("jws")?,
    })
}

impl Db {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        Self::init(conn)
    }

    #[cfg(test)]
    pub fn memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn conn(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn upsert_program(&self, slug: &str, p: &ProgramInput) -> Result<Program> {
        let now = Utc::now();
        self.conn().execute(
            "INSERT INTO programs
                (slug, title, description, skills, criteria, validity_months, image_url, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)
             ON CONFLICT(slug) DO UPDATE SET
                title = excluded.title, description = excluded.description,
                skills = excluded.skills, criteria = excluded.criteria,
                validity_months = excluded.validity_months, image_url = excluded.image_url,
                updated_at = excluded.updated_at",
            params![
                slug,
                p.title,
                p.description,
                serde_json::to_string(&p.skills)?,
                p.criteria,
                p.validity_months,
                p.image_url,
                now
            ],
        )?;
        Ok(self.program(slug)?.expect("program was just written"))
    }

    pub fn program(&self, slug: &str) -> Result<Option<Program>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT * FROM programs WHERE slug = ?1",
                [slug],
                program_from_row,
            )
            .optional()?)
    }

    pub fn programs(&self) -> Result<Vec<Program>> {
        let conn = self.conn();
        let mut stmt = conn.prepare("SELECT * FROM programs ORDER BY title")?;
        let rows = stmt.query_map([], program_from_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Deletes a program that has never been used. Programs with certificates
    /// are kept, because their pages are linked from people's profiles.
    pub fn delete_program(&self, slug: &str) -> Result<DeleteProgram> {
        let conn = self.conn();
        let used: u32 = conn.query_row(
            "SELECT COUNT(*) FROM certificates WHERE program_slug = ?1",
            [slug],
            |r| r.get(0),
        )?;
        if used > 0 {
            return Ok(DeleteProgram::InUse(used));
        }
        let n = conn.execute("DELETE FROM programs WHERE slug = ?1", [slug])?;
        Ok(if n == 1 {
            DeleteProgram::Deleted
        } else {
            DeleteProgram::NotFound
        })
    }

    pub fn insert_certificate(&self, c: &Certificate) -> Result<()> {
        self.conn().execute(
            "INSERT INTO certificates
                (id, program_slug, recipient_name, recipient_email, evidence_url,
                 issued_at, expires_at, revoked_at, revoke_reason, jws, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, NULL, ?8, ?9)",
            params![
                c.id,
                c.program_slug,
                c.recipient_name,
                c.recipient_email,
                c.evidence_url,
                c.issued_at,
                c.expires_at,
                c.jws,
                Utc::now()
            ],
        )?;
        Ok(())
    }

    pub fn certificate(&self, id: &str) -> Result<Option<Certificate>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT * FROM certificates WHERE id = ?1",
                [id],
                cert_from_row,
            )
            .optional()?)
    }

    pub fn certificates(&self, program: Option<&str>, limit: u32) -> Result<Vec<Certificate>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT * FROM certificates
             WHERE ?1 IS NULL OR program_slug = ?1
             ORDER BY issued_at DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![program, limit], cert_from_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Marks a certificate revoked. Returns false if it does not exist.
    pub fn revoke(&self, id: &str, reason: Option<&str>) -> Result<bool> {
        let n = self.conn().execute(
            "UPDATE certificates
             SET revoked_at = COALESCE(revoked_at, ?2), revoke_reason = ?3
             WHERE id = ?1",
            params![id, Utc::now(), reason],
        )?;
        Ok(n == 1)
    }
}
