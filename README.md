# open-certify: self-hosted digital certificates with Open Badges 3.0

[![CI](https://github.com/SpaceCorps/open-certify/actions/workflows/ci.yml/badge.svg)](https://github.com/SpaceCorps/open-certify/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/SpaceCorps/open-certify?label=version)](https://github.com/SpaceCorps/open-certify/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**open-certify is a small, self-hosted certificate issuer written in Rust.** Issue certificates for your
courses, trainings and partner programs, let anyone verify them online, and let people add them to
their LinkedIn profile with one click.

[Quick start](#quick-start) · [Configuration](#configuration) · [API](#api) · [Deploy](#deploy-on-sliplane) · [Releases](https://github.com/SpaceCorps/open-certify/releases/latest)

## Features


- Define **certification programs** (for example *OBOP Developer* or *Forward-Deployed AI Engineer*).
- **Issue** certificates to people through an admin API.
- Every certificate gets a **public verification page** (`/c/SC-XXXX-XXXX`) and a one-click **Add to LinkedIn profile** button.
- Certificates are signed **Open Badges 3.0** credentials (W3C Verifiable Credentials, VC-JWT with Ed25519), so anyone can check them, not just this server.
- **Revocation and expiry** are checked live.

It is a single binary with SQLite storage and no external services, and runs in about 10 MB of RAM.

## How LinkedIn works with it

LinkedIn has no API for third parties to write certifications to a profile. What it does provide is the
[Add to Profile](https://addtoprofile.linkedin.com/) link: a URL that opens the member's own profile with the
*Licenses & certifications* form already filled in (name, issuing organization, issue/expiry date,
credential ID and credential URL). The member clicks **Save**.

open-certify generates that link for every valid certificate. The credential URL points back to the
verification page, so anyone who clicks it on the profile sees the live status.

You need **no LinkedIn developer app and no review**. To show your company logo next to the certification,
set `LINKEDIN_ORG_ID` to your LinkedIn company page's numeric id (on the company page, open the admin view:
the number in `linkedin.com/company/<id>/admin`).

## Quick start

```sh
export ADMIN_TOKEN=$(openssl rand -hex 24)
export PROGRAMS_FILE=programs.example.json
cargo run
```

The easiest way to issue certificates is the admin page at `/admin`: paste the admin token, pick the certification, type the recipient's name, and it gives you the certificate link, the LinkedIn link and a message to send. Or use the API:

```sh
curl -X POST http://localhost:8080/api/certificates \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"program":"obop-package-developer","recipient_name":"Ada Lovelace","recipient_email":"ada@example.com"}'
```

The response contains `url` (the verification page) and `linkedin_add_url`. Send both to the recipient.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `PUBLIC_URL` | `http://localhost:$PORT` | Public base URL. **It is signed into every credential, so set it to the final domain before issuing.** |
| `ADMIN_TOKEN` | *(unset: admin API off)* | Bearer token for the admin API, at least 24 characters. |
| `SIGNING_KEY` | *(generated)* | Base64 Ed25519 seed (32 bytes). If unset, a key is generated at `$DATA_DIR/signing.key`. |
| `DATA_DIR` | `./data` (`/data` in Docker) | SQLite database and generated key. |
| `ISSUER_NAME` | `SpaceCorps` | Organization name on pages, credentials and LinkedIn. |
| `ISSUER_URL`, `ISSUER_EMAIL` | | Optional, added to the issuer profile. |
| `LINKEDIN_ORG_ID` | | Numeric LinkedIn company id (adds your logo on LinkedIn). |
| `ID_PREFIX` | `SC` | Certificate id prefix: `SC-7K2M-Q9XD`. |
| `PROGRAMS_FILE` | | JSON file of programs, upserted at startup. Lets you keep programs in git. |
| `PORT` / `BIND` | `8080` / `0.0.0.0:$PORT` | Listen address. |
| `RUST_LOG` | `info` | Log level. |

**Back up the signing key.** If it is lost, existing certificates can no longer be verified. Generate one
to keep in your secret store:

```sh
openssl rand -base64 32
```

## API

Public:

| Method | Path | What it is |
|---|---|---|
| GET | `/` | Program list (HTML) |
| GET | `/programs/{slug}` | Program page (HTML) |
| GET | `/c/{id}` | Verification page with *Add to LinkedIn* (HTML) |
| GET | `/c/{id}/credential.json` | The Open Badges 3.0 credential |
| GET | `/c/{id}/credential.jwt` | The signed VC-JWT |
| GET | `/api/programs`, `/api/programs/{slug}` | Programs (JSON) |
| GET | `/api/certificates/{id}` | Certificate, status and credential (JSON; no email) |
| POST | `/api/verify` | `{"jws": "..."}`: checks the signature, plus revocation and expiry if issued here |
| GET | `/issuer`, `/.well-known/jwks.json` | Issuer profile and public key |
| GET | `/healthz` | Health check |
| GET | `/admin` | Admin page for issuing and revoking (asks for the token) |

Admin (`Authorization: Bearer $ADMIN_TOKEN`):

| Method | Path | Body |
|---|---|---|
| PUT | `/api/programs/{slug}` | `{"title", "description", "skills": [], "criteria", "validity_months", "image_url"}` |
| DELETE | `/api/programs/{slug}` | Only for programs with no certificates |
| POST | `/api/certificates` | `{"program", "recipient_name", "recipient_email"?, "evidence_url"?, "issued_at"?, "expires_at"?}` |
| GET | `/api/certificates?program=&limit=` | Lists issued certificates, including emails |
| POST | `/api/certificates/{id}/revoke` | `{"reason"?}` |

The recipient's email is never shown publicly. Inside the credential it appears only as a salted SHA-256
hash, which lets the holder prove the certificate is theirs.

## Deploy on Sliplane

1. In Sliplane, create a service from this GitHub repository. It builds the `Dockerfile`.
2. Add a **volume** mounted at `/data`.
3. Set the environment variables: `PUBLIC_URL` (for example `https://certs.spacecorps.example`),
   `ADMIN_TOKEN`, `SIGNING_KEY`, `ISSUER_NAME`, and optionally `LINKEDIN_ORG_ID` and
   `PROGRAMS_FILE=/etc/open-certify/programs.example.json` (or your own file baked into the image).
4. Expose port **8080**, set the health check path to `/healthz`, and attach your custom domain.

Set `PUBLIC_URL` to the custom domain **before** issuing the first certificate.

## Development

```sh
cargo test
cargo run
```

On Windows, if linking fails with `LNK1104` in a deeply nested folder, set `CARGO_TARGET_DIR` to a short path.

## Related projects

- [obop](https://github.com/SpaceCorps/obop): open-source business platform: accounting, CRM, sales and more
- [Sliplane CLI](https://github.com/SpaceCorps/Sliplane-Cli): deploy it to Sliplane from your terminal
- [open-apply](https://github.com/SpaceCorps/open-apply): run a job search with an AI agent

Built by [SpaceCorps](https://spacecorps.tech). More projects: [github.com/SpaceCorps](https://github.com/SpaceCorps).

## License

MIT
