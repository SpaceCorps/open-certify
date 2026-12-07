//! Server-rendered public pages. No JavaScript, no external assets.

use crate::{
    config::Config,
    db::{Certificate, Program},
    web::Status,
};

pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

const CSS: &str = r#"
:root{--bg:#0b0d14;--panel:#141824;--line:#262c3d;--text:#e8ebf3;--muted:#9aa3b8;--accent:#7aa2ff;--ok:#3ecf8e;--warn:#f2b84b;--bad:#ff6b6b}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
a{color:var(--accent)}
main{max-width:760px;margin:0 auto;padding:40px 20px 64px}
header.top{display:flex;justify-content:space-between;align-items:center;margin-bottom:32px;color:var(--muted);font-size:14px}
header.top a{color:var(--text);text-decoration:none;font-weight:600;letter-spacing:.02em}
.card{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:28px}
.card+.card{margin-top:16px}
h1{font-size:30px;line-height:1.2;margin:6px 0 4px}
h2{font-size:15px;text-transform:uppercase;letter-spacing:.08em;color:var(--muted);margin:0 0 10px}
.eyebrow{color:var(--muted);font-size:14px}
.recipient{font-size:22px;margin:18px 0 2px}
dl{display:grid;grid-template-columns:max-content 1fr;gap:6px 18px;margin:20px 0 0}
dt{color:var(--muted)}dd{margin:0}
.pill{display:inline-block;padding:3px 10px;border-radius:999px;font-size:13px;font-weight:600}
.valid{background:#3ecf8e22;color:var(--ok)}.expired{background:#f2b84b22;color:var(--warn)}
.revoked,.invalid_signature{background:#ff6b6b22;color:var(--bad)}
.tags{display:flex;flex-wrap:wrap;gap:6px;padding:0;margin:0;list-style:none}
.tags li{border:1px solid var(--line);border-radius:6px;padding:2px 8px;font-size:14px}
.actions{display:flex;flex-wrap:wrap;gap:10px;margin-top:24px}
.btn{display:inline-block;padding:10px 16px;border-radius:8px;border:1px solid var(--line);color:var(--text);text-decoration:none;font-weight:600;font-size:15px}
.btn.primary{background:#0a66c2;border-color:#0a66c2;color:#fff}
.list a{display:block;padding:14px 0;border-top:1px solid var(--line);text-decoration:none;color:var(--text)}
.list a:first-child{border-top:0}
.list small{display:block;color:var(--muted)}
pre{white-space:pre-wrap;word-break:break-all;font-size:12px;color:var(--muted);margin:0}
footer{margin-top:32px;color:var(--muted);font-size:13px;text-align:center}
"#;

fn layout(cfg: &Config, title: &str, description: &str, url: &str, body: &str) -> String {
    let issuer = esc(&cfg.issuer_name);
    format!(
        r#"<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{t} · {issuer}</title>
<meta name="description" content="{d}">
<meta property="og:type" content="website"><meta property="og:site_name" content="{issuer}">
<meta property="og:title" content="{t}"><meta property="og:description" content="{d}">
<meta property="og:url" content="{u}">
<style>{CSS}</style>
</head><body><main>
<header class="top"><a href="/">{issuer} Certifications</a><span>Verified credentials</span></header>
{body}
<footer>Issued and verified by {issuer} · <a href="/.well-known/jwks.json">public key</a> · powered by open-certify</footer>
</main></body></html>"#,
        t = esc(title),
        d = esc(description),
        u = esc(url),
    )
}

fn tags(skills: &[String]) -> String {
    if skills.is_empty() {
        return String::new();
    }
    let items: String = skills
        .iter()
        .map(|s| format!("<li>{}</li>", esc(s)))
        .collect();
    format!(r#"<ul class="tags">{items}</ul>"#)
}

fn paragraphs(text: &str) -> String {
    text.split("\n\n")
        .filter(|p| !p.trim().is_empty())
        .map(|p| {
            format!(
                "<p>{}</p>",
                inline_code(&esc(p.trim())).replace('\n', "<br>")
            )
        })
        .collect()
}

pub fn home(cfg: &Config, programs: &[Program]) -> String {
    let items: String = if programs.is_empty() {
        "<p class=\"eyebrow\">No certification programs yet.</p>".into()
    } else {
        programs
            .iter()
            .map(|p| {
                format!(
                    r#"<a href="/programs/{}"><strong>{}</strong><small>{}</small></a>"#,
                    esc(&p.slug),
                    esc(&p.title),
                    esc(p.description.lines().next().unwrap_or_default())
                )
            })
            .collect()
    };
    let body = format!(
        r#"<section class="card"><h2>Certification programs</h2><div class="list">{items}</div></section>
<section class="card"><h2>Verify a certificate</h2><p class="eyebrow">Open the link on the holder's profile, or go to <code>/c/&lt;certificate id&gt;</code>.</p></section>"#
    );
    layout(
        cfg,
        "Certifications",
        &format!("Certification programs issued by {}", cfg.issuer_name),
        &cfg.public_url,
        &body,
    )
}

pub fn program(cfg: &Config, p: &Program) -> String {
    let validity = match p.validity_months {
        Some(m) => format!("Valid for {m} months, then renewable."),
        None => "Does not expire.".into(),
    };
    let body = format!(
        r#"<section class="card">
<div class="eyebrow">{issuer} certification</div>
<h1>{title}</h1>
{desc}
<h2 style="margin-top:22px">Skills</h2>{tags}
</section>
<section class="card"><h2>How it is earned</h2>{criteria}<p class="eyebrow">{validity}</p></section>"#,
        issuer = esc(&cfg.issuer_name),
        title = esc(&p.title),
        desc = paragraphs(&p.description),
        tags = tags(&p.skills),
        criteria = paragraphs(&p.criteria),
    );
    layout(
        cfg,
        &p.title,
        &p.description,
        &format!("{}/programs/{}", cfg.public_url, p.slug),
        &body,
    )
}

fn date(t: chrono::DateTime<chrono::Utc>) -> String {
    t.format("%-d %B %Y").to_string()
}

pub fn certificate(
    cfg: &Config,
    p: &Program,
    c: &Certificate,
    status: Status,
    linkedin_url: Option<&str>,
) -> String {
    let (label, note) = match status {
        Status::Valid => ("Valid", String::new()),
        Status::Expired => (
            "Expired",
            "This certificate has passed its expiry date.".into(),
        ),
        Status::Revoked => (
            "Revoked",
            format!(
                "This certificate was revoked{}.",
                c.revoke_reason
                    .as_deref()
                    .map(|r| format!(": {}", esc(r)))
                    .unwrap_or_default()
            ),
        ),
        Status::InvalidSignature => (
            "Not verifiable",
            "The stored credential does not match the issuer's signature.".into(),
        ),
    };
    let status_class = serde_json::to_value(status)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default();
    let expires = c
        .expires_at
        .map(|e| format!("<dt>Expires</dt><dd>{}</dd>", date(e)))
        .unwrap_or_default();
    let evidence = c
        .evidence_url
        .as_deref()
        .map(|u| {
            format!(
                r#"<dt>Evidence</dt><dd><a href="{0}" rel="nofollow noopener">{0}</a></dd>"#,
                esc(u)
            )
        })
        .unwrap_or_default();
    let linkedin = linkedin_url
        .map(|u| {
            format!(
                r#"<a class="btn primary" href="{}" rel="noopener">Add to LinkedIn profile</a>"#,
                esc(u)
            )
        })
        .unwrap_or_default();
    let id = esc(&c.id);
    let body = format!(
        r#"<section class="card">
<span class="pill {status_class}">{label}</span>
<div class="eyebrow" style="margin-top:14px">{issuer} certifies that</div>
<div class="recipient"><strong>{name}</strong></div>
<div class="eyebrow">has earned</div>
<h1>{title}</h1>
{note}
<dl>
<dt>Issued</dt><dd>{issued}</dd>{expires}
<dt>Credential ID</dt><dd><code>{id}</code></dd>{evidence}
</dl>
<div class="actions">{linkedin}
<a class="btn" href="/c/{id}/credential.json">Download credential</a>
<a class="btn" href="/programs/{slug}">About this certification</a></div>
</section>
<section class="card"><h2>Skills</h2>{tags}</section>
<section class="card"><h2>Signed credential (Open Badges 3.0, VC-JWT)</h2>
<pre>{jws}</pre>
<p class="eyebrow">Check it with <code>POST /api/verify</code> or any JOSE library and the issuer's <a href="/.well-known/jwks.json">public key</a>.</p></section>"#,
        issuer = esc(&cfg.issuer_name),
        name = esc(&c.recipient_name),
        title = esc(&p.title),
        note = if note.is_empty() {
            note
        } else {
            format!("<p>{note}</p>")
        },
        issued = date(c.issued_at),
        slug = esc(&p.slug),
        tags = tags(&p.skills),
        jws = esc(&c.jws),
    );
    layout(
        cfg,
        &format!("{} – {}", c.recipient_name, p.title),
        &format!(
            "{} earned the {} certification from {}.",
            c.recipient_name, p.title, cfg.issuer_name
        ),
        &format!("{}/c/{}", cfg.public_url, c.id),
        &body,
    )
}

pub fn not_found(cfg: &Config, what: &str) -> String {
    layout(
        cfg,
        "Not found",
        "Not found",
        &cfg.public_url,
        &format!(
            r#"<section class="card"><h1>Not found</h1><p class="eyebrow">No {} with that id. Check the link and try again.</p></section>"#,
            esc(what)
        ),
    )
}

/// Turns `text` spans (already HTML-escaped) into <code> elements.
fn inline_code(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for (i, part) in s.split('`').enumerate() {
        if i % 2 == 1 {
            out.push_str("<code>");
            out.push_str(part);
            out.push_str("</code>");
        } else {
            out.push_str(part);
        }
    }
    // An unmatched backtick leaves an unclosed <code>; fall back to plain text.
    if s.matches('`').count() % 2 == 1 {
        return s.to_string();
    }
    out
}
