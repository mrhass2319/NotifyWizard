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
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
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

/// Origin/Referer must match the public origin for state-changing requests.
pub fn origin_ok(headers: &HeaderMap, public_origin: &str) -> bool {
    if let Some(origin) = headers.get(header::ORIGIN) {
        return origin.to_str().map(|o| o == public_origin).unwrap_or(false);
    }
    if let Some(referer) = headers.get(header::REFERER).and_then(|v| v.to_str().ok()) {
        if let Ok(u) = url::Url::parse(referer) {
            return u.origin().ascii_serialization() == public_origin;
        }
        return false;
    }
    false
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
        let s = c.build("aa_session", "tok", None, SameSite::Strict);
        assert_eq!(s, "__Host-aa_session=tok; Path=/; HttpOnly; SameSite=Strict; Secure");
        let d = CookieCfg { secure: false }.build("aa_session", "tok", Some(10), SameSite::Lax);
        assert_eq!(d, "aa_session=tok; Path=/; HttpOnly; SameSite=Lax; Max-Age=10");
    }

    #[test]
    fn cookie_read() {
        let c = CookieCfg { secure: true };
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, HeaderValue::from_static("a=1; __Host-aa_session=xyz; aa_session=bad"));
        assert_eq!(c.read(&h, "aa_session").as_deref(), Some("xyz"));
        assert_eq!(CookieCfg { secure: false }.read(&h, "aa_session").as_deref(), Some("bad"));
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
