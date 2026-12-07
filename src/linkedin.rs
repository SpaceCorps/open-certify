//! LinkedIn "Add to profile" link. It needs no API keys and no app review:
//! it opens the member's own profile with the certification form pre-filled.

use chrono::{DateTime, Datelike, Utc};
use url::Url;

use crate::config::Config;

pub struct Cert<'a> {
    pub name: &'a str,
    pub id: &'a str,
    pub url: &'a str,
    pub issued_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
}

pub fn add_to_profile_url(cfg: &Config, c: &Cert) -> String {
    let mut u = Url::parse("https://www.linkedin.com/profile/add").expect("static url");
    {
        let mut q = u.query_pairs_mut();
        q.append_pair("startTask", "CERTIFICATION_NAME");
        q.append_pair("name", c.name);
        match &cfg.linkedin_org_id {
            Some(id) => q.append_pair("organizationId", id),
            None => q.append_pair("organizationName", &cfg.issuer_name),
        };
        q.append_pair("issueYear", &c.issued_at.year().to_string());
        q.append_pair("issueMonth", &c.issued_at.month().to_string());
        if let Some(e) = c.expires_at {
            q.append_pair("expirationYear", &e.year().to_string());
            q.append_pair("expirationMonth", &e.month().to_string());
        }
        q.append_pair("certUrl", c.url);
        q.append_pair("certId", c.id);
    }
    u.into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn builds_prefilled_link() {
        let mut cfg = Config::for_tests();
        cfg.linkedin_org_id = Some("12345".into());
        let url = add_to_profile_url(
            &cfg,
            &Cert {
                name: "OBOP Developer",
                id: "SC-ABCD-EFGH",
                url: "https://certs.example.test/c/SC-ABCD-EFGH",
                issued_at: Utc.with_ymd_and_hms(2026, 12, 7, 0, 0, 0).unwrap(),
                expires_at: None,
            },
        );
        assert!(
            url.starts_with("https://www.linkedin.com/profile/add?startTask=CERTIFICATION_NAME")
        );
        assert!(url.contains("name=OBOP+Developer"));
        assert!(url.contains("organizationId=12345"));
        assert!(url.contains("issueYear=2026&issueMonth=12"));
        assert!(url.contains("certId=SC-ABCD-EFGH"));
        assert!(!url.contains("expirationYear"));
    }
}
