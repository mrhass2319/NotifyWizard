//! HTTP security primitives: response headers, cookies, CSRF and origin checks.

use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue};
use axum::middleware::Next;
use axum::response::Response;

use crate::util::ct_eq;

pub const GLOBAL_CSP: &str = "default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; frame-src 'self'";
pub const PREVIEW_CSP: &str =
    "default-src 'none'; style-src 'unsafe-inline'; img-src https: data:; sandbox; frame-ancestors 'self'";
pub const PERMISSIONS_POLICY: &str = "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()";

/// Adds security headers to every response. Handlers may set their own
/// `Content-Security-Policy` / `X-Frame-Options` (template preview) which are
/// left untouched.
pub async fn security_headers(State(hsts): State<bool>, req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    apply_security_headers(res.headers_mut(), hsts);
    res
}

pub fn apply_security_headers(h: &mut HeaderMap, hsts: bool) {
    let set_default = |h: &mut HeaderMap, name: HeaderName, value: &'static str| {
        if !h.contains_key(&name) {
            h.insert(name, HeaderValue::from_static(value));
        }
    };
    set_default(h, header::CONTENT_SECURITY_POLICY, GLOBAL_CSP);
    set_default(h, header::X_FRAME_OPTIONS, "DENY");
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    // `no-referrer` would make browsers send `Origin: null` on same-origin form
    // POSTs, defeating the Origin check; `same-origin` still leaks nothing cross-site.
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    h.insert(HeaderName::from_static("permissions-policy"), HeaderValue::from_static(PERMISSIONS_POLICY));
    h.insert(HeaderName::from_static("cross-origin-opener-policy"), HeaderValue::from_static("same-origin"));
    h.insert(HeaderName::from_static("cross-origin-resource-policy"), HeaderValue::from_static("same-origin"));
    if hsts {
        h.insert(header::STRICT_TRANSPORT_SECURITY, HeaderValue::from_static("max-age=63072000; includeSubDomains"));
    }
    set_default(h, header::CACHE_CONTROL, "no-store");
}

/// Cookie names / attributes depend on whether we run in insecure dev mode.
#[derive(Clone, Copy, Debug)]
pub struct CookieCfg {
    pub secure: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SameSite {
    Strict,
    Lax,
}

impl CookieCfg {
    pub fn name(&self, base: &str) -> String {
        if self.secure {
            format!("__Host-{base}")
        } else {
            base.to_owned()
        }
    }

    /// `Set-Cookie` value. `max_age = None` → session cookie; `Some(0)` → delete.
    pub fn build(&self, base: &str, value: &str, max_age: Option<i64>, same_site: SameSite) -> String {
        let mut s = format!("{}={}; Path=/; HttpOnly", self.name(base), value);
        s.push_str(match same_site {
            SameSite::Strict => "; SameSite=Strict",
            SameSite::Lax => "; SameSite=Lax",
        });
        if self.secure {
            s.push_str("; Secure");
        }
        if let Some(age) = max_age {
            s.push_str(&format!("; Max-Age={age}"));
        }
        s
    }

    pub fn clear(&self, base: &str) -> String {
        self.build(base, "", Some(0), SameSite::Strict)
    }

    /// Read a cookie value by base name from request headers.
    pub fn read(&self, headers: &HeaderMap, base: &str) -> Option<String> {
        let name = self.name(base);
        headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(';'))
            .filter_map(|pair| pair.trim().split_once('='))
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.to_owned())
            .filter(|v| !v.is_empty() && v.len() <= 512)
    }
}

/// Result of the same-origin check for state-changing requests.
#[derive(Debug, PartialEq, Eq)]
pub enum OriginCheck {
    Ok,
    /// The browser is on a different origin than `NOTIFYWIZARD_PUBLIC_URL`
    /// (e.g. opened via another IP/hostname/port, or a genuine cross-site post).
    Mismatch(String),
    /// No usable origin signal at all.
    Missing,
}

/// Origin (or, when the browser withholds it, `Sec-Fetch-Site` / Referer)
/// must match the public origin for state-changing requests.
pub fn origin_check(headers: &HeaderMap, public_origin: &str) -> OriginCheck {
    let text = |n: header::HeaderName| headers.get(n).and_then(|v| v.to_str().ok());
    match text(header::ORIGIN) {
        Some(o) if o == public_origin => return OriginCheck::Ok,
        Some(o) if o != "null" => return OriginCheck::Mismatch(o.to_owned()),
        None if headers.contains_key(header::ORIGIN) => return OriginCheck::Missing,
        _ => {}
    }
    if let Some(site) = text(HeaderName::from_static("sec-fetch-site")) {
        return if site == "same-origin" { OriginCheck::Ok } else { OriginCheck::Mismatch(format!("{site} request")) };
    }
    match text(header::REFERER).map(url::Url::parse) {
        Some(Ok(u)) => {
            let o = u.origin().ascii_serialization();
            if o == public_origin {
                OriginCheck::Ok
            } else {
                OriginCheck::Mismatch(o)
            }
        }
        _ => OriginCheck::Missing,
    }
}

pub fn origin_ok(headers: &HeaderMap, public_origin: &str) -> bool {
    origin_check(headers, public_origin) == OriginCheck::Ok
}

/// Constant-time CSRF token check.
pub fn csrf_ok(expected: &str, provided: Option<&str>) -> bool {
    match provided {
        Some(p) if !expected.is_empty() => ct_eq(expected, p),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_attributes() {
        let c = CookieCfg { secure: true };
        let s = c.build("nw_session", "tok", None, SameSite::Strict);
        assert_eq!(s, "__Host-nw_session=tok; Path=/; HttpOnly; SameSite=Strict; Secure");
        let d = CookieCfg { secure: false }.build("nw_session", "tok", Some(10), SameSite::Lax);
        assert_eq!(d, "nw_session=tok; Path=/; HttpOnly; SameSite=Lax; Max-Age=10");
    }

    #[test]
    fn cookie_read() {
        let c = CookieCfg { secure: true };
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, HeaderValue::from_static("a=1; __Host-nw_session=xyz; nw_session=bad"));
        assert_eq!(c.read(&h, "nw_session").as_deref(), Some("xyz"));
        assert_eq!(CookieCfg { secure: false }.read(&h, "nw_session").as_deref(), Some("bad"));
    }

    #[test]
    fn origin_checks() {
        let mut h = HeaderMap::new();
        assert!(!origin_ok(&h, "https://hub.test"));
        h.insert(header::REFERER, HeaderValue::from_static("https://hub.test/rules"));
        assert!(origin_ok(&h, "https://hub.test"));
        h.insert(header::ORIGIN, HeaderValue::from_static("https://evil.test"));
        assert!(!origin_ok(&h, "https://hub.test"));
        h.insert(header::ORIGIN, HeaderValue::from_static("https://hub.test"));
        assert!(origin_ok(&h, "https://hub.test"));
    }

    #[test]
    fn null_origin_falls_back_to_fetch_metadata() {
        let mut h = HeaderMap::new();
        h.insert(header::ORIGIN, HeaderValue::from_static("null"));
        assert_eq!(origin_check(&h, "https://hub.test"), OriginCheck::Missing);
        h.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        assert!(origin_ok(&h, "https://hub.test"));
        h.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        assert!(!origin_ok(&h, "https://hub.test"));
        h.remove("sec-fetch-site");
        h.insert(header::REFERER, HeaderValue::from_static("https://hub.test/setup"));
        assert!(origin_ok(&h, "https://hub.test"));
    }

    #[test]
    fn wrong_host_reports_mismatch() {
        let mut h = HeaderMap::new();
        h.insert(header::ORIGIN, HeaderValue::from_static("https://10.0.0.5:8443"));
        h.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        assert_eq!(
            origin_check(&h, "https://192.168.1.10:8443"),
            OriginCheck::Mismatch("https://10.0.0.5:8443".into())
        );
    }

    #[test]
    fn csrf_compare() {
        assert!(csrf_ok("abc", Some("abc")));
        assert!(!csrf_ok("abc", Some("abd")));
        assert!(!csrf_ok("abc", None));
        assert!(!csrf_ok("", Some("")));
    }

    #[test]
    fn headers_preserve_route_csp() {
        let mut h = HeaderMap::new();
        h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(PREVIEW_CSP));
        apply_security_headers(&mut h, true);
        assert_eq!(h[header::CONTENT_SECURITY_POLICY], PREVIEW_CSP);
        assert!(h.contains_key(header::STRICT_TRANSPORT_SECURITY));
        let mut h2 = HeaderMap::new();
        apply_security_headers(&mut h2, false);
        assert_eq!(h2[header::CONTENT_SECURITY_POLICY], GLOBAL_CSP);
        assert!(!h2.contains_key(header::STRICT_TRANSPORT_SECURITY));
        assert_eq!(h2[header::CACHE_CONTROL], "no-store");
    }
}
