//! Generic JSON / form / XML webhooks. Ported from Apprise `custom_json.py`,
//! `custom_form.py` and `custom_xml.py` (`+Header`, `-param`, `:payload` args).

use async_trait::async_trait;
use reqwest::Method;
use secrecy::SecretString;
use serde_json::{Map, Value};
use url::Url;

use super::*;
use crate::format::escape_html;
use crate::transport::HttpRequest;
use crate::url::AppriseUrl;
use crate::{Message, Transport};

macro_rules! info {
    ($name:ident, $id:literal, $label:literal, $schemas:expr, $example:literal) => {
        pub(crate) static $name: ServiceInfo = ServiceInfo {
            id: $id,
            name: $label,
            schemas: $schemas,
            docs_url: concat!("https://appriseit.com/services/", $id, "/"),
            tier: 1,
            // Generic webhooks default to plain text, as in upstream Apprise.
            supports_markdown: false,
            supports_html: false,
            max_body_len: None,
            example: $example,
        };
    };
}

info!(JSON_INFO, "json", "JSON Webhook", &["json", "jsons"], "jsons://{host}/{path}");
info!(FORM_INFO, "form", "Form Webhook", &["form", "forms"], "forms://{host}/{path}");
info!(XML_INFO, "xml", "XML (SOAP) Webhook", &["xml", "xmls"], "xmls://{host}/{path}");

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Json,
    Form,
    Xml,
}

pub(crate) struct Webhook {
    kind: Kind,
    method: Method,
    auth: Option<(String, Option<SecretString>)>,
    headers: Vec<(String, String)>,
    params: Vec<(String, String)>,
    payload_map: Vec<(String, String)>,
    secure: bool,
    pub(crate) base: Url,
}

const FORBIDDEN_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "te",
    "trailer",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "expect",
];

fn valid_header(k: &str, v: &str) -> Result<(), ParseError> {
    let name_ok = !k.is_empty()
        && k.len() <= 128
        && k.chars().all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c));
    if !name_ok || FORBIDDEN_HEADERS.contains(&k.to_ascii_lowercase().as_str()) {
        return Err(invalid("header", format!("header `{k}` is not allowed")));
    }
    if v.len() > 4096 || v.chars().any(|c| c.is_control()) {
        return Err(invalid("header", format!("invalid value for header `{k}`")));
    }
    Ok(())
}

fn valid_xml_name(k: &str) -> bool {
    k.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && k.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        && !k.to_ascii_lowercase().starts_with("xml")
}

impl Webhook {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let (kind, secure) = match u.schema.as_str() {
            "json" => (Kind::Json, false),
            "jsons" => (Kind::Json, true),
            "form" => (Kind::Form, false),
            "forms" => (Kind::Form, true),
            "xml" => (Kind::Xml, false),
            "xmls" => (Kind::Xml, true),
            s => return Err(ParseError::UnsupportedSchema(s.to_string())),
        };
        let method = match u.get("method").map(str::to_ascii_uppercase).as_deref() {
            None | Some("POST") => Method::POST,
            Some("GET") => Method::GET,
            Some("PUT") => Method::PUT,
            Some("PATCH") => Method::PATCH,
            Some("DELETE") => Method::DELETE,
            Some("HEAD") => Method::HEAD,
            Some(_) => return Err(invalid("method", "expected GET|POST|PUT|PATCH|DELETE|HEAD")),
        };
        for (k, v) in &u.headers {
            valid_header(k, v)?;
        }
        if kind == Kind::Xml {
            for (k, v) in &u.payload_map {
                if !valid_xml_name(k) || (!v.is_empty() && !valid_xml_name(v)) {
                    return Err(invalid("payload", "invalid XML element name"));
                }
            }
        }
        Ok(Self {
            kind,
            method,
            auth: u.user.clone().map(|user| (user, u.password.clone().map(secret))),
            headers: u.headers.clone(),
            params: u.params.clone(),
            payload_map: u.payload_map.clone(),
            secure,
            base: u.base_url(secure, &u.path)?,
        })
    }

    /// Standard Apprise payload with `:key=value` remaps applied
    /// (existing key + value → rename, existing key + empty → drop, else add).
    fn fields(&self, message: &Message) -> Vec<(String, String)> {
        let mut fields: Vec<(String, String)> = vec![
            ("version".into(), "1.0".into()),
            ("title".into(), message.title.clone()),
            ("message".into(), message.body.clone()),
            ("type".into(), type_str(message.notify_type).into()),
        ];
        for (k, v) in &self.payload_map {
            if let Some(pos) = fields.iter().position(|(fk, _)| fk == k) {
                if v.is_empty() {
                    fields.remove(pos);
                } else {
                    fields[pos].0 = v.clone();
                }
            } else {
                fields.push((k.clone(), v.clone()));
            }
        }
        fields
    }

    fn xml(&self, fields: &[(String, String)]) -> String {
        let mut inner = String::new();
        for (k, v) in fields {
            let tag = match k.as_str() {
                "version" => "Version",
                "title" => "Subject",
                "type" => "MessageType",
                "message" => "Message",
                other => other,
            };
            inner.push_str(&format!("<{tag}>{}</{tag}>", escape_html(v)));
        }
        format!(
            "<?xml version='1.0' encoding='utf-8'?>\
<soapenv:Envelope xmlns:soapenv=\"http://schemas.xmlsoap.org/soap/envelope/\" \
xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\" \
xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">\
<soapenv:Body><Notification xmlns:xsi=\"http://nuxref.com/apprise/NotifyXML-1.1.xsd\">\
{inner}</Notification></soapenv:Body></soapenv:Envelope>"
        )
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Webhook::from_url(url)?))
}

#[async_trait]
impl Notifier for Webhook {
    fn service(&self) -> &'static ServiceInfo {
        match self.kind {
            Kind::Json => &JSON_INFO,
            Kind::Form => &FORM_INFO,
            Kind::Xml => &XML_INFO,
        }
    }

    fn redacted_url(&self) -> String {
        let schema = self.service().schemas[usize::from(self.secure)];
        let auth = match &self.auth {
            Some((u, Some(_))) => format!("{}:{MASK}@", crate::url::enc(u)),
            Some((u, None)) => format!("{}@", crate::url::enc(u)),
            None => String::new(),
        };
        let mut q = vec![format!("method={}", self.method)];
        q.extend(self.headers.iter().map(|(k, _)| format!("+{}={MASK}", crate::url::enc(k))));
        q.extend(self.params.iter().map(|(k, _)| format!("-{}={MASK}", crate::url::enc(k))));
        format!("{schema}://{auth}{}{}/?{}", display_host(&self.base), display_path(&self.base), q.join("&"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let mut url = self.base.clone();
        if !self.params.is_empty() {
            let mut q = url.query_pairs_mut();
            for (k, v) in &self.params {
                q.append_pair(k, v);
            }
        }
        let fields = self.fields(message);
        let mut req = HttpRequest::new(self.method.clone(), url);
        if self.method != Method::HEAD {
            req = match self.kind {
                Kind::Json => {
                    let map: Map<String, Value> = fields.into_iter().map(|(k, v)| (k, Value::String(v))).collect();
                    let mut map = map;
                    // Apprise always includes an (empty) attachments list.
                    if !self.payload_map.iter().any(|(k, v)| k == "attachments" && v.is_empty()) {
                        map.entry("attachments").or_insert(Value::Array(Vec::new()));
                    }
                    let obj = Value::Object(map);
                    req.json(obj)
                }
                Kind::Form => req.form(fields),
                Kind::Xml => req.raw("application/xml; charset=utf-8", self.xml(&fields).into_bytes()),
            };
        }
        for (k, v) in &self.headers {
            req = req.header(k, v.clone()).secret(v);
        }
        if let Some((u, p)) = &self.auth {
            req = req.basic(u, p.as_ref().map(expose));
        }
        for (_, v) in &self.params {
            req = req.secret(v);
        }
        transport.send(req, |_| None).await
    }
}
