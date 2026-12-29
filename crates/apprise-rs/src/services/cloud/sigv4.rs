//! AWS Signature Version 4 request signing (shared by ses, sns, awswhatsapp)
//! plus the common Apprise AWS credential URL layout.

use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit as _, Mac};
use secrecy::SecretString;
use sha2::{Digest, Sha256};

use super::super::*;
use crate::url::AppriseUrl;

type HmacSha256 = Hmac<Sha256>;

/// AWS credentials and target region.
pub(crate) struct AwsCreds {
    pub access_key: String,
    pub secret_key: SecretString,
    pub session_token: Option<SecretString>,
    pub region: String,
}

impl AwsCreds {
    pub(crate) fn secrets(&self) -> Vec<&str> {
        let mut v = vec![expose(&self.secret_key)];
        if let Some(t) = &self.session_token {
            v.push(expose(t));
        }
        v
    }
}

/// Upstream `IS_REGION`: `{country}-{area}-{no}`, normalised to lowercase.
pub(crate) fn region(s: &str) -> Option<String> {
    let s = s.trim().to_ascii_lowercase();
    let (country, rest) = s.split_once('-')?;
    let (area, no) = rest.rsplit_once('-')?;
    let ok = country.len() == 2
        && country.chars().all(|c| c.is_ascii_lowercase())
        && !area.is_empty()
        && area.chars().all(|c| c.is_ascii_lowercase() || c == '-')
        && !area.starts_with('-')
        && !area.ends_with('-')
        && !no.is_empty()
        && no.len() <= 3
        && no.chars().all(|c| c.is_ascii_digit());
    ok.then_some(s)
}

/// Split `[access_key?]/{secret...}/{region}/{rest...}` path entries. The
/// secret may contain `/`, so it extends up to the first region-like entry.
/// `stop` ends the secret early (e.g. at the first email for SES).
pub(crate) fn split_secret(entries: &[String], stop: impl Fn(&str) -> bool) -> (Option<String>, Option<String>, usize) {
    let mut parts = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        if let Some(r) = region(e) {
            return ((!parts.is_empty()).then(|| parts.join("/")), Some(r), i + 1);
        }
        if stop(e) {
            return ((!parts.is_empty()).then(|| parts.join("/")), None, i);
        }
        parts.push(e.as_str());
    }
    ((!parts.is_empty()).then(|| parts.join("/")), None, entries.len())
}

/// Validate and assemble credentials, applying `?key=`/`?access=`,
/// `?secret=`, `?region=` and `?token=` overrides.
pub(crate) fn creds(
    u: &AppriseUrl,
    access: Option<String>,
    secret_key: Option<String>,
    region_name: Option<String>,
    token_val: Option<String>,
) -> Result<AwsCreds, ParseError> {
    let access = u.get_any(&["key", "access"]).map(str::to_string).or(access);
    let access = token(access.as_deref(), "access_key", 16..=128, |c| c.is_ascii_alphanumeric())?;
    let secret_key = u.get("secret").map(str::to_string).or(secret_key).ok_or(ParseError::Missing("secret_key"))?;
    if secret_key.is_empty() || secret_key.len() > 256 || !secret_key.chars().all(|c| c.is_ascii_graphic()) {
        return Err(invalid("secret_key", "invalid AWS secret access key"));
    }
    let region_name = match u.get("region") {
        Some(r) => Some(region(r).ok_or_else(|| invalid("region", "invalid AWS region"))?),
        None => region_name,
    }
    .ok_or(ParseError::Missing("region"))?;
    let tok = u.get("token").map(str::to_string).or(token_val).filter(|t| !t.is_empty());
    if let Some(t) = &tok {
        if t.len() > 4096 || !t.chars().all(|c| c.is_ascii_graphic()) {
            return Err(invalid("token", "invalid AWS session token"));
        }
    }
    Ok(AwsCreds {
        access_key: access,
        secret_key: secret(secret_key),
        session_token: tok.map(secret),
        region: region_name,
    })
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    // HMAC accepts keys of any length, so construction cannot fail.
    match HmacSha256::new_from_slice(key) {
        Ok(mut m) => {
            m.update(data);
            m.finalize().into_bytes().to_vec()
        }
        Err(_) => Vec::new(),
    }
}

fn uri_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn canonical_query(url: &::url::Url) -> String {
    let mut pairs: Vec<(String, String)> = url.query_pairs().map(|(k, v)| (uri_encode(&k), uri_encode(&v))).collect();
    pairs.sort();
    pairs.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&")
}

fn host_header(url: &::url::Url) -> String {
    let host = url.host_str().unwrap_or_default();
    match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    }
}

/// Compute the SigV4 headers (`x-amz-date`, optional
/// `x-amz-security-token` and `authorization`) for a request. `headers` are
/// extra headers to sign (e.g. `content-type`); `host` is always signed.
pub(crate) fn sign(
    creds: &AwsCreds,
    service: &str,
    method: &str,
    url: &::url::Url,
    headers: &[(&str, &str)],
    payload: &[u8],
    now: DateTime<Utc>,
) -> Vec<(String, String)> {
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date = now.format("%Y%m%d").to_string();
    let mut signed: Vec<(String, String)> =
        headers.iter().map(|(k, v)| (k.to_ascii_lowercase(), v.trim().to_string())).collect();
    signed.push(("host".into(), host_header(url)));
    signed.push(("x-amz-date".into(), amz_date.clone()));
    if let Some(t) = &creds.session_token {
        signed.push(("x-amz-security-token".into(), expose(t).to_string()));
    }
    signed.sort();
    let canonical_headers: String = signed.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed_headers = signed.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>().join(";");
    let path = if url.path().is_empty() { "/" } else { url.path() };
    let canonical = format!(
        "{method}\n{path}\n{}\n{canonical_headers}\n{signed_headers}\n{}",
        canonical_query(url),
        hex::encode(Sha256::digest(payload))
    );
    let scope = format!("{date}/{}/{service}/aws4_request", creds.region);
    let to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}", hex::encode(Sha256::digest(canonical.as_bytes())));
    let k_date = hmac(format!("AWS4{}", expose(&creds.secret_key)).as_bytes(), date.as_bytes());
    let k_region = hmac(&k_date, creds.region.as_bytes());
    let k_service = hmac(&k_region, service.as_bytes());
    let k_signing = hmac(&k_service, b"aws4_request");
    let signature = hex::encode(hmac(&k_signing, to_sign.as_bytes()));
    let mut out = vec![("X-Amz-Date".to_string(), amz_date)];
    if let Some(t) = &creds.session_token {
        out.push(("X-Amz-Security-Token".to_string(), expose(t).to_string()));
    }
    out.push((
        "Authorization".to_string(),
        format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
            creds.access_key
        ),
    ));
    out
}

/// Build a SigV4-signed POST with a raw body.
pub(crate) fn signed_post(
    creds: &AwsCreds,
    service: &str,
    url: ::url::Url,
    content_type: &str,
    body: Vec<u8>,
    fixed: bool,
) -> crate::transport::HttpRequest {
    let headers = sign(creds, service, "POST", &url, &[("Content-Type", content_type)], &body, Utc::now());
    let mut req = crate::transport::HttpRequest::post(url).fixed(fixed);
    for s in creds.secrets() {
        req = req.secret(s);
    }
    for (k, v) in headers {
        req = req.header(&k, v);
    }
    req.raw(content_type, body)
}

/// Form-encode AWS query API parameters.
pub(crate) fn form_body(pairs: &[(String, String)]) -> Vec<u8> {
    serde_urlencoded::to_string(pairs).unwrap_or_default().into_bytes()
}

pub(crate) const FORM: &str = "application/x-www-form-urlencoded; charset=utf-8";

/// `?region=` style regional AWS endpoint.
pub(crate) fn endpoint(prefix: &str, region: &str, path: &str) -> Result<::url::Url, ParseError> {
    ::url::Url::parse(&format!("https://{prefix}.{region}.amazonaws.com{path}"))
        .map_err(|_| invalid("region", "invalid AWS region"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn example() -> AwsCreds {
        AwsCreds {
            access_key: "AKIDEXAMPLE".into(),
            secret_key: secret("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"),
            session_token: None,
            region: "us-east-1".into(),
        }
    }

    fn when() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2015, 8, 30, 12, 36, 0).single().expect("test")
    }

    fn auth(h: &[(String, String)]) -> &str {
        &h.iter().find(|(k, _)| k == "Authorization").expect("test").1
    }

    #[test]
    fn aws_test_suite_get_vanilla() {
        let url = ::url::Url::parse("https://example.amazonaws.com/").expect("test");
        let h = sign(&example(), "service", "GET", &url, &[], b"", when());
        assert_eq!(
            auth(&h),
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
             SignedHeaders=host;x-amz-date, \
             Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
    }

    #[test]
    fn aws_docs_iam_list_users() {
        let url = ::url::Url::parse("https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08").expect("test");
        let ct = [("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")];
        let h = sign(&example(), "iam", "GET", &url, &ct, b"", when());
        assert!(auth(&h).ends_with("Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"));
        assert!(auth(&h).contains("SignedHeaders=content-type;host;x-amz-date,"));
    }

    #[test]
    fn region_and_secret_split() {
        assert_eq!(region("US-East-1").as_deref(), Some("us-east-1"));
        assert_eq!(region("ap-southeast-2").as_deref(), Some("ap-southeast-2"));
        assert!(region("useast1").is_none());
        let e: Vec<String> = ["abc", "d/e", "us-west-2", "+15551234567"].iter().map(|s| s.to_string()).collect();
        assert_eq!(split_secret(&e, |_| false), (Some("abc/d/e".into()), Some("us-west-2".into()), 3));
    }
}
