//! Apprise URL parsing helpers.
//!
//! Apprise URLs are not always valid RFC 3986 URLs (tokens containing `:`,
//! `#channel` path segments, ...), so we use a small dedicated parser.

use ::url::Url;
use percent_encoding::percent_decode_str;

use crate::ParseError;

/// Split `schema://rest`, returning the lowercase schema and the remainder.
pub(crate) fn split_schema(url: &str) -> Result<(String, &str), ParseError> {
    let (schema, rest) =
        url.split_once("://").ok_or_else(|| ParseError::InvalidUrl("expected `schema://...`".into()))?;
    if schema.is_empty()
        || schema.len() > 32
        || !schema.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return Err(ParseError::InvalidUrl("malformed schema".into()));
    }
    Ok((schema.to_ascii_lowercase(), rest))
}

pub(crate) fn decode(s: &str) -> Result<String, ParseError> {
    percent_decode_str(s)
        .decode_utf8()
        .map(|c| c.into_owned())
        .map_err(|_| ParseError::InvalidUrl("invalid percent-encoding".into()))
}

/// Split a comma/space separated list (Apprise `parse_list`).
pub(crate) fn split_list(s: &str) -> Vec<String> {
    s.split(|c: char| c == ',' || c == ' ' || c == ';' || c.is_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

#[derive(Debug, Clone, Default)]
pub(crate) struct AppriseUrl {
    pub schema: String,
    pub user: Option<String>,
    pub password: Option<String>,
    /// Host as given (case preserved, IPv6 keeps brackets). May be a token.
    pub host: String,
    pub port: Option<u16>,
    /// Decoded, non-empty path segments.
    pub path: Vec<String>,
    /// Plain query args (lowercase keys).
    pub query: Vec<(String, String)>,
    /// `+Key=Value` → HTTP headers.
    pub headers: Vec<(String, String)>,
    /// `-key=value` → extra GET parameters.
    pub params: Vec<(String, String)>,
    /// `:key=value` → payload mapping.
    pub payload_map: Vec<(String, String)>,
}

impl AppriseUrl {
    pub(crate) fn parse(url: &str) -> Result<Self, ParseError> {
        let (schema, rest) = split_schema(url)?;
        Self::parse_rest(schema, rest)
    }

    pub(crate) fn parse_rest(schema: String, rest: &str) -> Result<Self, ParseError> {
        if rest.chars().any(|c| c.is_control() || c == ' ') {
            return Err(ParseError::InvalidUrl("URL contains whitespace or control characters".into()));
        }
        let mut out = AppriseUrl { schema, ..Default::default() };
        let (main, query) = match rest.split_once('?') {
            Some((m, q)) => (m, Some(q)),
            None => (rest, None),
        };
        let (authority, path) = match main.split_once('/') {
            Some((a, p)) => (a, p),
            None => (main, ""),
        };
        let hostport = match authority.rsplit_once('@') {
            Some((userinfo, hp)) => {
                let (u, p) = match userinfo.split_once(':') {
                    Some((u, p)) => (u, Some(p)),
                    None => (userinfo, None),
                };
                if !u.is_empty() {
                    out.user = Some(decode(u)?);
                }
                if let Some(p) = p.filter(|p| !p.is_empty()) {
                    out.password = Some(decode(p)?);
                }
                hp
            }
            None => authority,
        };
        if let Some(v6) = hostport.strip_prefix('[') {
            let (h, after) =
                v6.split_once(']').ok_or_else(|| ParseError::InvalidUrl("unterminated IPv6 literal".into()))?;
            out.host = format!("[{h}]");
            if let Some(port) = after.strip_prefix(':') {
                out.port = Some(parse_port(port)?);
            } else if !after.is_empty() {
                return Err(ParseError::InvalidUrl("malformed host".into()));
            }
        } else {
            match hostport.rsplit_once(':') {
                Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
                    out.host = decode(h)?;
                    out.port = Some(parse_port(p)?);
                }
                Some((h, "")) => out.host = decode(h)?,
                _ => out.host = decode(hostport)?,
            }
        }
        for seg in path.split('/') {
            if !seg.is_empty() {
                out.path.push(decode(seg)?);
            }
        }
        if let Some(q) = query {
            for pair in q.split('&').filter(|p| !p.is_empty()) {
                let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                let v = decode(v)?;
                if let Some(k) = k.strip_prefix('+') {
                    out.headers.push((decode(k)?, v));
                } else if let Some(k) = k.strip_prefix('-') {
                    out.params.push((decode(k)?, v));
                } else if let Some(k) = k.strip_prefix(':') {
                    out.payload_map.push((decode(k)?, v));
                } else if let Some(k) = k.strip_prefix("%2B").or_else(|| k.strip_prefix("%2b")) {
                    out.headers.push((decode(k)?, v));
                } else {
                    out.query.push((decode(k)?.to_ascii_lowercase(), v));
                }
            }
        }
        Ok(out)
    }

    /// Last value of a query argument (Apprise semantics: last wins), non-empty.
    pub(crate) fn get(&self, key: &str) -> Option<&str> {
        self.query.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v.as_str()).filter(|v| !v.is_empty())
    }

    pub(crate) fn get_any(&self, keys: &[&str]) -> Option<&str> {
        keys.iter().find_map(|k| self.get(k))
    }

    pub(crate) fn get_bool(&self, key: &str, default: bool) -> bool {
        match self.get(key).map(str::to_ascii_lowercase).as_deref() {
            Some("yes" | "y" | "true" | "1" | "on" | "enable" | "enabled") => true,
            Some("no" | "n" | "false" | "0" | "off" | "disable" | "disabled") => false,
            _ => default,
        }
    }

    /// Values for `to=` style list args.
    pub(crate) fn get_list(&self, key: &str) -> Vec<String> {
        self.query.iter().filter(|(k, _)| k == key).flat_map(|(_, v)| split_list(v)).collect()
    }

    /// Validated, lowercase network hostname (IPv6 keeps brackets).
    pub(crate) fn hostname(&self) -> Result<String, ParseError> {
        validate_hostname(&self.host)
    }

    /// Build a base URL `scheme://host[:port]/prefix...`.
    pub(crate) fn base_url(&self, secure: bool, prefix: &[String]) -> Result<Url, ParseError> {
        base_url(secure, &self.hostname()?, self.port, prefix)
    }
}

fn parse_port(p: &str) -> Result<u16, ParseError> {
    match p.parse::<u16>() {
        Ok(0) | Err(_) => Err(ParseError::InvalidValue { field: "port", reason: "must be 1-65535".into() }),
        Ok(p) => Ok(p),
    }
}

pub(crate) fn validate_hostname(host: &str) -> Result<String, ParseError> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return Err(ParseError::Missing("host"));
    }
    let ok = if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        inner.parse::<std::net::Ipv6Addr>().is_ok()
    } else {
        host.len() <= 253
            && host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                    && !label.starts_with('-')
                    && !label.ends_with('-')
            })
    };
    if ok {
        Ok(host)
    } else {
        Err(ParseError::InvalidValue { field: "host", reason: "not a valid hostname".into() })
    }
}

pub(crate) fn base_url(secure: bool, host: &str, port: Option<u16>, prefix: &[String]) -> Result<Url, ParseError> {
    let scheme = if secure { "https" } else { "http" };
    let port = port.map(|p| format!(":{p}")).unwrap_or_default();
    let mut url =
        Url::parse(&format!("{scheme}://{host}{port}/")).map_err(|e| ParseError::InvalidUrl(e.to_string()))?;
    push_segments(&mut url, prefix.iter().map(String::as_str))?;
    Ok(url)
}

/// Append (percent-encoded) path segments to `url`.
pub(crate) fn push_segments<'a>(url: &mut Url, segs: impl IntoIterator<Item = &'a str>) -> Result<(), ParseError> {
    let mut p = url.path_segments_mut().map_err(|_| ParseError::InvalidUrl("URL cannot be a base".into()))?;
    p.pop_if_empty();
    for s in segs {
        p.push(s);
    }
    Ok(())
}

/// Clone `base` and append segments; used at send time.
pub(crate) fn join(base: &Url, segs: &[&str]) -> Url {
    let mut u = base.clone();
    if let Ok(mut p) = u.path_segments_mut() {
        p.pop_if_empty();
        for s in segs {
            p.push(s);
        }
    }
    u
}

/// Percent-encode a component for redacted URL display.
pub(crate) fn enc(s: &str) -> String {
    percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC)
        .to_string()
        .replace("%2D", "-")
        .replace("%2E", ".")
        .replace("%5F", "_")
        .replace("%40", "@")
        .replace("%23", "#")
        .replace("%2B", "+")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_components() {
        let u = AppriseUrl::parse(
            "JSON://us%40r:p%3Ass@Example.com:8080/a/%23b/?+X-Token=abc&-p=1&:message=msg&Format=markdown",
        )
        .expect("parse");
        assert_eq!(u.schema, "json");
        assert_eq!(u.user.as_deref(), Some("us@r"));
        assert_eq!(u.password.as_deref(), Some("p:ss"));
        assert_eq!(u.host, "Example.com");
        assert_eq!(u.hostname().expect("host"), "example.com");
        assert_eq!(u.port, Some(8080));
        assert_eq!(u.path, vec!["a", "#b"]);
        assert_eq!(u.headers, vec![("X-Token".into(), "abc".into())]);
        assert_eq!(u.params, vec![("p".into(), "1".into())]);
        assert_eq!(u.payload_map, vec![("message".into(), "msg".into())]);
        assert_eq!(u.get("format"), Some("markdown"));
    }

    #[test]
    fn token_hosts_and_ipv6() {
        let u = AppriseUrl::parse("tgram://123:abc/456").expect("parse");
        assert_eq!(u.host, "123:abc");
        assert_eq!(u.port, None);
        let u = AppriseUrl::parse("ntfy://[::1]:80/t").expect("parse");
        assert_eq!(u.hostname().expect("host"), "[::1]");
        assert!(AppriseUrl::parse("ntfy://host:99999/t").is_err());
        assert!(AppriseUrl::parse("nope").is_err());
        assert!(validate_hostname("bad host!").is_err());
    }
}
