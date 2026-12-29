//! `/connections`: connectors, sources, per-app setup instructions.

use std::collections::HashMap;

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use base64::Engine;
use minijinja::{context, Value};
use shared_types::{AppKind, SourceSecrets};

use crate::auth::{AuthCtx, AuthForm, FormData};
use crate::models::*;
use crate::repo::{self, WorkspaceId};
use crate::state::AppState;
use crate::ui::{self, redirect_flash};
use crate::util;
use crate::web::{AppError, AppResult};

pub const CONNECTOR_PORT: u16 = 8090;
pub const MIN_POLL_SECS: u64 = 30;
pub const MAX_POLL_SECS: u64 = 86_400;
pub const ENROLLMENT_HOURS: i64 = 1;

fn caps_ctx(app: AppKind) -> Value {
    let c = adapters::capabilities(app);
    context! {
        webhook => c.webhook, poll => c.poll, ingest => c.apprise_ingest, ntfy => c.ntfy_ingest,
        newsletter => c.newsletter, login => needs_login(app),
        events => c.events.iter().map(|k| k.label()).collect::<Vec<_>>(),
    }
}

/// Apps that authenticate with a username/password instead of an API key.
pub fn needs_login(app: AppKind) -> bool {
    matches!(app, AppKind::Qbittorrent | AppKind::Jdownloader)
}

/// Apps whose polling works without an API key.
fn poll_without_key(app: AppKind) -> bool {
    matches!(app, AppKind::Recyclarr | AppKind::Qbittorrent | AppKind::Jdownloader | AppKind::Custom)
}

fn icon_path(app: AppKind) -> String {
    format!("/static/icons/{}.svg", app.slug())
}

fn health_ctx(s: &Source) -> Value {
    let h = source_health_summary(s);
    let checks: Vec<_> = s
        .status
        .iter()
        .flat_map(|st| st.health.iter())
        .map(|c| {
            let level = match c.level {
                shared_types::HealthLevel::Ok => "ok",
                shared_types::HealthLevel::Notice => "notice",
                shared_types::HealthLevel::Warning => "warn",
                shared_types::HealthLevel::Error => "error",
            };
            context! { source => c.source, level => level, message => c.message, wiki_url => c.wiki_url }
        })
        .collect();
    context! { level => h.level, count => h.count, label => h.label, checks => checks }
}

fn app_options() -> Value {
    let to = |core: bool| {
        AppKind::ALL
            .iter()
            .filter(|a| a.is_core() == core)
            .map(|a| context! { slug => a.slug(), name => a.display_name() })
            .collect::<Vec<_>>()
    };
    context! { core => to(true), phase2 => to(false) }
}

/// Human setup steps for configuring the upstream app.
pub fn instructions(app: AppKind, source_id: Option<&str>, connector_host: &str) -> Vec<String> {
    let sid = source_id.unwrap_or("<source id, shown after saving>");
    let hook = format!("http://{connector_host}:{CONNECTOR_PORT}/hooks/{sid}");
    let notify = format!("http://{connector_host}:{CONNECTOR_PORT}/notify/<ingest key>");
    let name = app.display_name();
    let mut v = Vec::new();
    match app {
        AppKind::Sonarr
        | AppKind::Radarr
        | AppKind::Lidarr
        | AppKind::Prowlarr
        | AppKind::WhisparrV2
        | AppKind::WhisparrEros => {
            v.push(format!("In {name}: Settings → Connect → + → Webhook."));
            v.push(format!("URL: {hook}   Method: POST"));
            v.push("Username / Password: the webhook credentials generated here (shown once after saving).".into());
            v.push("Tick the triggers you want notifications for (e.g. On Grab, On Import, On Health Issue), click Test, then Save.".into());
            v.push(format!("For polling, copy the API key from {name}: Settings → General → Security → API Key."));
            if app.sensitive_by_default() {
                v.push("Titles and artwork from this source are redacted unless a destination explicitly allows sensitive content.".into());
            }
        }
        AppKind::Seerr => {
            v.push("In Seerr: Settings → Notifications → Webhook → enable the agent.".into());
            v.push(format!("Webhook URL: {hook}"));
            v.push(
                "Authorization Header: Basic credentials built from the generated webhook username/password.".into(),
            );
            v.push("Keep the default JSON payload; select the request/issue notification types you want.".into());
            v.push("For polling, use the API key from Settings → General.".into());
        }
        AppKind::Ombi => {
            v.push("In Ombi: Settings → Notifications → Webhook.".into());
            v.push(format!("Base URL: {hook}"));
            v.push("Ombi webhooks are unsigned: keep the connector on a private network or use polling only.".into());
            v.push("For polling, use the API key from Settings → Configuration → General.".into());
        }
        AppKind::Unpackerr => {
            v.push("In unpackerr.conf add a [[webhook]] section:".into());
            v.push(format!("url = \"http://<user>:<password>@{connector_host}:{CONNECTOR_PORT}/hooks/{sid}\" (use the generated webhook credentials)"));
            v.push("Polling requires Unpackerr's web server/API to be enabled.".into());
        }
        AppKind::Audiobookshelf => {
            v.push("In Audiobookshelf: Settings → Notifications.".into());
            v.push(format!("Apprise API URL: {notify}"));
            v.push(
                "Enable the notification events you want (podcast episode downloaded, backups, RSS failures).".into(),
            );
            v.push(
                "For polling new audiobooks, create an API token (library-scoped if your version supports it).".into(),
            );
        }
        AppKind::Shelfmark | AppKind::Bazarr => {
            v.push(format!("In {name}: Settings → Notifications → add an Apprise notification URL:"));
            v.push(format!("apprise://{connector_host}:{CONNECTOR_PORT}/<ingest key>  (posts to {notify})"));
            v.push("Enable the events you want, then send a test notification.".into());
            if app == AppKind::Bazarr {
                v.push("For polling, copy the API key from Bazarr: Settings → General → Security.".into());
            } else {
                v.push("For polling, use a read-only API key if your Shelfmark version offers one.".into());
            }
        }
        AppKind::BookOrbit => {
            v.push("BookOrbit has no outbound webhook: enable polling.".into());
            v.push("Create a read-only API key limited to the libraries you want to watch (BookOrbit → Settings → API keys).".into());
        }
        AppKind::Recyclarr => {
            v.push("Recyclarr is polled through Recyclarr Server (sync job results). No webhook is available.".into());
            v.push("Use the Recyclarr Server base URL including its route prefix.".into());
        }
        AppKind::Qbittorrent => {
            v.push("Base URL: the qBittorrent WebUI address, e.g. http://192.168.1.10:8080 (Tools → Options → Web UI must be enabled).".into());
            v.push(
                "Enter the WebUI username and password below; the connector only logs in and reads the transfer list."
                    .into(),
            );
            v.push("\"Bypass authentication for clients on localhost / whitelisted subnets\" is not needed; keep authentication on.".into());
            v.push("Enable polling to get \"download added\" and \"download completed\" notifications.".into());
        }
        AppKind::Slskd => {
            v.push("In slskd.yml add an API key under web → authentication → api_keys, e.g. notifywizard: { key: <random 16+ chars>, role: readonly }, then restart slskd.".into());
            v.push("Paste that key into the API key field and enable polling. Base URL: the slskd web address, e.g. http://192.168.1.10:5030.".into());
        }
        AppKind::Jdownloader => {
            v.push("In JDownloader: Settings → Advanced Settings → search \"API\" → enable \"Deprecated API\" (the local API on port 3128), then restart JDownloader.".into());
            v.push("Base URL: http://<jdownloader-host>:3128. Only fill in username/password if you protected the local API.".into());
            v.push("Enable polling to get download notifications (the connector only reads the download list).".into());
        }
        AppKind::Questarr => {
            v.push("In Questarr: Settings → General → copy the API key and paste it into the API key field.".into());
            v.push("Base URL: the Questarr address as reachable from the connector; enable polling.".into());
        }
        AppKind::Custom => {
            v.push("Any app that can send Apprise or ntfy notifications can use a custom source: enable the Apprise and/or ntfy ingest below and generate an ingest key.".into());
            v.push(format!("Apprise: apprise://{connector_host}:{CONNECTOR_PORT}/<ingest key> or json://{connector_host}:{CONNECTOR_PORT}/notify/<ingest key> (both post to {notify})."));
        }
    }
    if adapters::capabilities(app).ntfy_ingest {
        let ntfy = format!("http://{connector_host}:{CONNECTOR_PORT}/ntfy");
        v.push(format!(
            "ntfy: apps that publish to ntfy (e.g. {name}'s ntfy notification) can use server URL {ntfy}, any topic name, and the ingest key as access token; tick \"Accept ntfy publishes\"."
        ));
    }
    v
}

fn decode_pubkey(b64: &str) -> Option<crypto_box::PublicKey> {
    let engines = [
        &base64::engine::general_purpose::STANDARD,
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        &base64::engine::general_purpose::STANDARD_NO_PAD,
    ];
    engines.iter().find_map(|e| {
        let bytes = e.decode(b64.trim()).ok()?;
        let arr: [u8; 32] = bytes.try_into().ok()?;
        Some(crypto_box::PublicKey::from(arr))
    })
}

pub fn valid_pubkey(b64: &str) -> bool {
    decode_pubkey(b64).is_some()
}

/// Seal source secrets to the connector's public key (base64 ciphertext).
pub fn seal_secrets(pubkey_b64: &str, secrets: &SourceSecrets) -> anyhow::Result<String> {
    let pk = decode_pubkey(pubkey_b64).ok_or_else(|| anyhow::anyhow!("connector public key is invalid"))?;
    let json = zeroize::Zeroizing::new(serde_json::to_vec(secrets)?);
    let sealed = pk.seal(&mut rand::rngs::OsRng, &json).map_err(|_| anyhow::anyhow!("sealing failed"))?;
    Ok(base64::engine::general_purpose::STANDARD.encode(sealed))
}

fn connector_host(c: Option<&Connector>) -> String {
    c.and_then(|c| c.hostname.clone()).filter(|h| !h.is_empty()).unwrap_or_else(|| "<connector-host>".into())
}

pub async fn page(State(state): State<AppState>, ctx: AuthCtx, headers: HeaderMap) -> AppResult {
    let mut connectors: Vec<Connector> = state.repo.ws_list(&ctx.ws).await?;
    connectors.sort_by_key(|a| a.created_at);
    let mut sources: Vec<Source> = state.repo.ws_list(&ctx.ws).await?;
    sources.sort_by(|a, b| a.name.cmp(&b.name));
    let names: HashMap<&str, &str> = connectors.iter().map(|c| (c.id.as_str(), c.name.as_str())).collect();
    let source_rows: Vec<_> = sources
        .iter()
        .map(|s| {
            let st = s.status.as_ref();
            context! {
                id => s.id, name => s.name, app => s.app.display_name(), enabled => s.enabled,
                connector => names.get(s.connector_id.as_str()).copied().unwrap_or("(removed)"),
                reachable => st.map(|x| x.reachable),
                version => st.and_then(|x| x.app_version.clone()),
                last_ok => st.and_then(|x| x.last_ok_at),
                last_error => st.and_then(|x| x.last_error.clone()),
                webhook => s.webhook_enabled, poll => s.poll_enabled, ingest => s.apprise_ingest_enabled,
                ntfy => s.ntfy_ingest_enabled, caps => caps_ctx(s.app),
                app_slug => s.app.slug(), icon => icon_path(s.app), health => health_ctx(s),
                last_seen => s.status_at,
            }
        })
        .collect();
    let connector_rows: Vec<_> = connectors
        .iter()
        .map(|c| {
            context! {
                id => c.id, name => c.name, hostname => c.hostname, version => c.version,
                last_seen => c.last_seen, revoked => c.revoked, created_at => c.created_at,
                sources => sources.iter().filter(|s| s.connector_id == c.id).count(),
            }
        })
        .collect();
    let app_caps: Vec<_> = AppKind::ALL
        .iter()
        .map(|a| context! { name => a.display_name(), slug => a.slug(), core => a.is_core(), caps => caps_ctx(*a) })
        .collect();
    ui::page(
        &state,
        &ctx,
        &headers,
        "connections.html",
        "connections",
        context! { connectors => connector_rows, sources => source_rows, app_caps => app_caps },
    )
    .await
}

pub async fn create_enrollment(State(state): State<AppState>, f: AuthForm) -> AppResult {
    let ctx = &f.ctx;
    ctx.require(Role::Admin)?;
    let name = util::truncate(&f.form.text_or("name"), 80);
    if name.is_empty() {
        return Ok(redirect_flash(&state, "/connections", "error", "Give the connector a name."));
    }
    let token = util::random_token();
    let e = Enrollment {
        workspace_id: ctx.ws.as_str().to_owned(),
        connector_name: name.clone(),
        expires_at: util::now() + chrono::Duration::hours(ENROLLMENT_HOURS),
        used: false,
    };
    state.repo.put_if(repo::ENROLLMENTS, &util::sha256_hex(&token), None, &e).await?;
    state.repo.audit(&ctx.ws, ctx.uid(), "connector.enrollment_created", &name, "").await;
    let mut snippet = format!(
        "# connector.toml (pass with --config or NOTIFYWIZARD_CONNECTOR_CONFIG)\nhub_url = \"{}\"\ndata_dir = \"/var/lib/notifywizard/connector\"\nlisten = \"0.0.0.0:8090\"\nenrollment_token = \"{}\"\n",
        state.origin(),
        token
    );
    if let Some(ca) = state.tls_ca_pem.get() {
        snippet.push_str(&format!(
            "# Trust only this hub's internal CA (SHA-256 {})\nhub_ca = \"\"\"\n{}\"\"\"\n",
            tls_server::pem_fingerprint(ca).unwrap_or_default(),
            ca.trim_end().to_owned() + "\n"
        ));
    }
    let headers = HeaderMap::new();
    ui::page(
        &state,
        ctx,
        &headers,
        "secret_once.html",
        "connections",
        context! {
            title => "Connector enrollment token",
            intro => format!("Enrollment token for connector \"{name}\". It is valid for {ENROLLMENT_HOURS} hour, works once, and is shown only now."),
            secret_items => vec![context! { label => "Enrollment token", value => token }],
            snippet => snippet,
            snippet_label => "Connector config file (also set NOTIFYWIZARD_MASTER_KEYS for its encrypted local store)",
            notes => vec![
                "Start the connector with this config; it generates its own key pair, enrolls once, and stores its connector token locally.",
                "The connector only makes outbound HTTPS requests to this hub. Remove enrollment_token from the config after the first successful start.",
            ],
            back => "/connections",
        },
    )
    .await
}

pub async fn revoke_connector(State(state): State<AppState>, Path(id): Path<String>, f: AuthForm) -> AppResult {
    let ctx = &f.ctx;
    ctx.require(Role::Admin)?;
    let updated = state
        .repo
        .ws_update::<Connector, _>(&ctx.ws, &id, |c| {
            c.map(|mut c| {
                c.revoked = true;
                c
            })
        })
        .await?
        .ok_or(AppError::NotFound)?;
    if !updated.token_hash.is_empty() {
        state.repo.delete(repo::CONNECTOR_TOKENS, &updated.token_hash).await?;
    }
    state.repo.audit(&ctx.ws, ctx.uid(), "connector.revoked", &updated.name, &id).await;
    Ok(redirect_flash(&state, "/connections", "success", &format!("Connector \"{}\" revoked.", updated.name)))
}

#[derive(Default, Clone, serde::Serialize)]
struct SourceFormView {
    id: Option<String>,
    name: String,
    app: String,
    connector_id: String,
    base_url: String,
    enabled: bool,
    webhook_enabled: bool,
    poll_enabled: bool,
    apprise_ingest_enabled: bool,
    ntfy_ingest_enabled: bool,
    poll_interval_secs: u64,
    tls_insecure: bool,
    flags: SecretFlags,
    health: Option<Value>,
    version: Option<String>,
    status_at: Option<chrono::DateTime<chrono::Utc>>,
}

impl From<&Source> for SourceFormView {
    fn from(s: &Source) -> Self {
        Self {
            id: Some(s.id.clone()),
            name: s.name.clone(),
            app: s.app.slug().to_owned(),
            connector_id: s.connector_id.clone(),
            base_url: s.base_url.clone(),
            enabled: s.enabled,
            webhook_enabled: s.webhook_enabled,
            poll_enabled: s.poll_enabled,
            apprise_ingest_enabled: s.apprise_ingest_enabled,
            ntfy_ingest_enabled: s.ntfy_ingest_enabled,
            poll_interval_secs: s.poll_interval_secs,
            tls_insecure: s.tls_insecure,
            flags: s.secret_flags,
            health: Some(health_ctx(s)),
            version: s.status.as_ref().and_then(|st| st.app_version.clone()),
            status_at: s.status_at,
        }
    }
}

async fn source_form(
    state: &AppState,
    ctx: &AuthCtx,
    headers: &HeaderMap,
    view: SourceFormView,
    error: Option<String>,
) -> AppResult {
    let connectors: Vec<Connector> = state.repo.ws_list(&ctx.ws).await?;
    let active: Vec<_> = connectors
        .iter()
        .filter(|c| !c.revoked)
        .map(|c| context! { id => c.id, name => c.name, hostname => c.hostname })
        .collect();
    let app = AppKind::from_slug(&view.app);
    let host = connector_host(connectors.iter().find(|c| c.id == view.connector_id));
    let (steps, caps) = match app {
        Some(a) => (instructions(a, view.id.as_deref(), &host), Some(caps_ctx(a))),
        None => (Vec::new(), None),
    };
    let mut res = ui::page(
        state,
        ctx,
        headers,
        "source_form.html",
        "connections",
        context! {
            source => view, apps => app_options(), connectors => active, error => error,
            steps => steps, caps => caps, app_name => app.map(|a| a.display_name()),
            min_poll => MIN_POLL_SECS, icon => app.map(icon_path),
        },
    )
    .await?;
    if error.is_some() {
        *res.status_mut() = axum::http::StatusCode::UNPROCESSABLE_ENTITY;
    }
    Ok(res)
}

pub async fn new_source(
    State(state): State<AppState>,
    ctx: AuthCtx,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> AppResult {
    ctx.require(Role::Operator)?;
    let app = q.get("app").and_then(|a| AppKind::from_slug(a)).unwrap_or(AppKind::Sonarr);
    let connectors: Vec<Connector> = state.repo.ws_list(&ctx.ws).await?;
    let view = SourceFormView {
        app: app.slug().to_owned(),
        connector_id: q
            .get("connector")
            .cloned()
            .or_else(|| connectors.iter().find(|c| !c.revoked).map(|c| c.id.clone()))
            .unwrap_or_default(),
        enabled: true,
        webhook_enabled: false,
        poll_enabled: false,
        poll_interval_secs: 300,
        ..Default::default()
    };
    source_form(&state, &ctx, &headers, view, None).await
}

pub async fn edit_source(
    State(state): State<AppState>,
    ctx: AuthCtx,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> AppResult {
    let s: Source = state.repo.ws_get(&ctx.ws, &id).await?.ok_or(AppError::NotFound)?;
    source_form(&state, &ctx, &headers, SourceFormView::from(&s), None).await
}

/// Normalize an upstream base URL (http/https, no credentials/query/fragment, no trailing slash).
pub fn normalize_base_url(raw: &str) -> Result<String, String> {
    let u = url::Url::parse(raw.trim()).map_err(|_| "Base URL is not a valid URL.".to_string())?;
    if !matches!(u.scheme(), "http" | "https") {
        return Err("Base URL must start with http:// or https://.".into());
    }
    if u.host_str().is_none() {
        return Err("Base URL needs a host.".into());
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err("Do not put credentials in the base URL; use the API key field.".into());
    }
    if u.query().is_some() || u.fragment().is_some() {
        return Err("Base URL must not contain a query string or fragment.".into());
    }
    Ok(u.as_str().trim_end_matches('/').to_owned())
}

/// Secrets supplied in this submission (and any generated ones to show once).
pub struct SecretInput {
    pub secrets: SourceSecrets,
    pub flags: SecretFlags,
    pub generated: Vec<(String, String)>,
}

pub fn read_secret_input(form: &FormData) -> Result<SecretInput, String> {
    let mut s = SourceSecrets::default();
    let mut flags = SecretFlags::default();
    let mut generated = Vec::new();
    if let Some(k) = form.text("api_key") {
        if k.len() > 512 {
            return Err("API key is too long.".into());
        }
        s.api_key = Some(k);
        flags.api_key = true;
    }
    if form.checked("generate_webhook") {
        let user = format!("arr-{}", util::random_alnum(8).to_lowercase());
        let pass = util::random_alnum(32);
        generated.push(("Webhook username".into(), user.clone()));
        generated.push(("Webhook password".into(), pass.clone()));
        s.webhook_username = Some(user);
        s.webhook_password = Some(pass);
        flags.webhook = true;
    } else {
        match (form.text("webhook_username"), form.text("webhook_password")) {
            (Some(u), Some(p)) => {
                if p.len() < 16 || u.len() > 128 || p.len() > 256 || u.contains(':') {
                    return Err("Webhook password must be at least 16 characters (username without ':').".into());
                }
                s.webhook_username = Some(u);
                s.webhook_password = Some(p);
                flags.webhook = true;
            }
            (None, None) => {}
            _ => return Err("Enter both webhook username and password (or generate them).".into()),
        }
    }
    match (form.text("login_username"), form.get("login_password").filter(|p| !p.is_empty())) {
        (Some(u), Some(p)) => {
            if u.len() > 128 || p.len() > 256 || u.chars().any(char::is_control) {
                return Err("Login username (max 128 characters) or password (max 256) is invalid.".into());
            }
            s.username = Some(u);
            s.password = Some(p.to_owned());
            flags.login = true;
        }
        (None, None) => {}
        _ => return Err("Enter both the login username and password.".into()),
    }
    if form.checked("generate_ingest") {
        let k = util::random_alnum(40);
        generated.push(("Apprise ingest key".into(), k.clone()));
        s.ingest_key = Some(k);
        flags.ingest = true;
    } else if let Some(k) = form.text("ingest_key") {
        if k.len() < 24 || k.len() > 128 || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            return Err("Ingest key must be 24–128 characters of letters, digits, '-' or '_'.".into());
        }
        s.ingest_key = Some(k);
        flags.ingest = true;
    }
    Ok(SecretInput { secrets: s, flags, generated })
}

/// Decide the resulting secret flags. Blank fields keep the existing sealed
/// blob only if nothing changed; otherwise every previously set secret must
/// be re-entered (unless the admin chose to drop missing ones).
pub fn merge_secret_flags(
    existing: SecretFlags,
    has_blob: bool,
    input: SecretFlags,
    drop_missing: bool,
) -> Result<Option<SecretFlags>, String> {
    let changed = input.api_key || input.webhook || input.ingest || input.login;
    if !changed {
        return Ok(None);
    }
    if has_blob && !drop_missing {
        let mut missing = Vec::new();
        if existing.api_key && !input.api_key {
            missing.push("API key");
        }
        if existing.webhook && !input.webhook {
            missing.push("webhook credentials");
        }
        if existing.ingest && !input.ingest {
            missing.push("ingest key");
        }
        if existing.login && !input.login {
            missing.push("login username/password");
        }
        if !missing.is_empty() {
            return Err(format!(
                "Secrets are sealed to the connector and cannot be read back. When changing one secret, re-enter the others too (missing: {}), or tick \"remove secrets I did not re-enter\".",
                missing.join(", ")
            ));
        }
    }
    Ok(Some(input))
}

async fn save_source(state: &AppState, f: &AuthForm, existing: Option<Source>) -> AppResult {
    let ctx = &f.ctx;
    let form = &f.form;
    let mut view = SourceFormView {
        id: existing.as_ref().map(|s| s.id.clone()),
        name: util::truncate(&form.text_or("name"), 100),
        app: form.text_or("app"),
        connector_id: form.text_or("connector_id"),
        base_url: form.text_or("base_url"),
        enabled: form.checked("enabled"),
        webhook_enabled: form.checked("webhook_enabled"),
        poll_enabled: form.checked("poll_enabled"),
        apprise_ingest_enabled: form.checked("apprise_ingest_enabled"),
        ntfy_ingest_enabled: form.checked("ntfy_ingest_enabled"),
        poll_interval_secs: form.text("poll_interval_secs").and_then(|v| v.parse().ok()).unwrap_or(300),
        tls_insecure: form.checked("tls_insecure"),
        flags: existing.as_ref().map(|s| s.secret_flags).unwrap_or_default(),
        health: existing.as_ref().map(health_ctx),
        version: existing.as_ref().and_then(|s| s.status.as_ref()).and_then(|st| st.app_version.clone()),
        status_at: existing.as_ref().and_then(|s| s.status_at),
    };
    let empty = HeaderMap::new();
    macro_rules! fail {
        ($msg:expr) => {
            return source_form(state, ctx, &empty, view.clone(), Some($msg.to_string())).await
        };
    }
    if view.name.is_empty() {
        fail!("Name is required.");
    }
    let Some(app) = AppKind::from_slug(&view.app) else { fail!("Choose an application.") };
    if let Some(e) = &existing {
        if e.app != app {
            fail!("The application type of an existing source cannot be changed; create a new source instead.");
        }
    }
    let connector = match state.repo.ws_get::<Connector>(&ctx.ws, &view.connector_id).await? {
        Some(c) if !c.revoked => c,
        _ => fail!("Choose an active connector (enroll one first)."),
    };
    let base_url = match normalize_base_url(&view.base_url) {
        Ok(u) => u,
        Err(e) => fail!(e),
    };
    view.base_url = base_url.clone();
    if !(MIN_POLL_SECS..=MAX_POLL_SECS).contains(&view.poll_interval_secs) {
        fail!(format!("Poll interval must be between {MIN_POLL_SECS} and {MAX_POLL_SECS} seconds."));
    }
    let caps = adapters::capabilities(app);
    if view.webhook_enabled && !caps.webhook {
        fail!(format!("{} does not support webhooks.", app.display_name()));
    }
    if view.poll_enabled && !caps.poll {
        fail!(format!("{} does not support polling.", app.display_name()));
    }
    if view.apprise_ingest_enabled && !caps.apprise_ingest {
        fail!(format!("{} does not support the Apprise ingest.", app.display_name()));
    }
    if view.ntfy_ingest_enabled && !caps.ntfy_ingest {
        fail!(format!("{} does not support the ntfy ingest.", app.display_name()));
    }
    let input = match read_secret_input(form) {
        Ok(i) => i,
        Err(e) => fail!(e),
    };
    let connector_changed = existing.as_ref().map(|e| e.connector_id != connector.id).unwrap_or(false);
    let has_blob = existing.as_ref().and_then(|e| e.sealed_secrets.as_ref()).is_some();
    let old_flags = existing.as_ref().map(|e| e.secret_flags).unwrap_or_default();
    let merged = match merge_secret_flags(
        old_flags,
        has_blob && !connector_changed,
        input.flags,
        form.checked("drop_missing"),
    ) {
        Ok(m) => m,
        Err(e) => fail!(e),
    };
    let (sealed, flags) = match merged {
        Some(flags) => (Some(seal_secrets(&connector.public_key_b64, &input.secrets)?), flags),
        None if connector_changed && has_blob => {
            fail!("Secrets are sealed to the previous connector. Re-enter them when moving a source to another connector.")
        }
        None => (existing.as_ref().and_then(|e| e.sealed_secrets.clone()), old_flags),
    };
    view.flags = flags;
    if view.webhook_enabled && !flags.webhook {
        fail!("Webhooks need credentials: generate them or enter a username and password.");
    }
    if (view.apprise_ingest_enabled || view.ntfy_ingest_enabled) && !flags.ingest {
        fail!("The Apprise/ntfy ingest needs an ingest key: generate one or enter it.");
    }
    if view.poll_enabled && app == AppKind::Qbittorrent && !flags.login {
        fail!("Polling qBittorrent needs the WebUI username and password.");
    }
    if view.poll_enabled && !flags.api_key && !poll_without_key(app) {
        fail!("Polling needs the application's API key.");
    }
    let is_new = existing.is_none();
    let source = Source {
        id: existing.as_ref().map(|e| e.id.clone()).unwrap_or_else(util::new_id),
        connector_id: connector.id.clone(),
        name: view.name.clone(),
        app,
        base_url,
        enabled: view.enabled,
        webhook_enabled: view.webhook_enabled,
        poll_enabled: view.poll_enabled,
        apprise_ingest_enabled: view.apprise_ingest_enabled,
        ntfy_ingest_enabled: view.ntfy_ingest_enabled,
        poll_interval_secs: view.poll_interval_secs,
        tls_insecure: view.tls_insecure,
        sealed_secrets: sealed,
        secret_flags: flags,
        revision: existing.as_ref().map(|e| e.revision + 1).unwrap_or(1),
        status: existing.as_ref().and_then(|e| e.status.clone()),
        status_at: existing.as_ref().and_then(|e| e.status_at),
    };
    state.repo.ws_put(&ctx.ws, &source.id, &source).await?;
    let action = if is_new { "source.created" } else { "source.updated" };
    state
        .repo
        .audit(
            &ctx.ws,
            ctx.uid(),
            action,
            &source.name,
            &format!("{} via connector {}", app.display_name(), connector.name),
        )
        .await;
    if input.flags != SecretFlags::default() {
        state
            .repo
            .audit(&ctx.ws, ctx.uid(), "source.secrets_changed", &source.name, &format!("{:?}", input.flags))
            .await;
    }
    if !input.generated.is_empty() {
        let host = connector_host(Some(&connector));
        let mut notes = instructions(app, Some(&source.id), &host);
        notes.insert(
            0,
            "Copy these values into the application now; they are sealed to your connector and cannot be shown again."
                .into(),
        );
        let items: Vec<_> = input.generated.iter().map(|(l, v)| context! { label => l, value => v }).collect();
        return ui::page(
            state,
            ctx,
            &empty,
            "secret_once.html",
            "connections",
            context! {
                title => format!("{} saved", source.name),
                intro => "Generated credentials (shown once):",
                secret_items => items,
                notes => notes,
                back => "/connections",
            },
        )
        .await;
    }
    Ok(redirect_flash(state, "/connections", "success", &format!("Source \"{}\" saved.", source.name)))
}

pub async fn create_source(State(state): State<AppState>, f: AuthForm) -> AppResult {
    f.ctx.require(Role::Operator)?;
    save_source(&state, &f, None).await
}

pub async fn update_source(State(state): State<AppState>, Path(id): Path<String>, f: AuthForm) -> AppResult {
    f.ctx.require(Role::Operator)?;
    let existing: Source = state.repo.ws_get(&f.ctx.ws, &id).await?.ok_or(AppError::NotFound)?;
    save_source(&state, &f, Some(existing)).await
}

pub async fn delete_source(State(state): State<AppState>, Path(id): Path<String>, f: AuthForm) -> AppResult {
    let ctx = &f.ctx;
    ctx.require(Role::Operator)?;
    let s: Source = state.repo.ws_get(&ctx.ws, &id).await?.ok_or(AppError::NotFound)?;
    state.repo.ws_delete::<Source>(&ctx.ws, &id).await?;
    state.repo.audit(&ctx.ws, ctx.uid(), "source.deleted", &s.name, &id).await;
    Ok(redirect_flash(&state, "/connections", "success", &format!("Source \"{}\" deleted.", s.name)))
}

/// Helper for tests / connector API: does this source belong to the connector?
pub async fn source_for_connector(
    state: &AppState,
    ws: &WorkspaceId,
    connector_id: &str,
    source_id: &str,
) -> Option<Source> {
    match state.repo.ws_get::<Source>(ws, source_id).await {
        Ok(Some(s)) if s.connector_id == connector_id => Some(s),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_merge_rules() {
        let none = SecretFlags::default();
        let api = SecretFlags { api_key: true, ..none };
        let all = SecretFlags { api_key: true, webhook: true, ingest: false, login: false };
        // nothing entered → keep
        assert_eq!(merge_secret_flags(all, true, none, false), Ok(None));
        // changing one with others set → error
        assert!(merge_secret_flags(all, true, api, false).is_err());
        // unless dropping missing
        assert_eq!(merge_secret_flags(all, true, api, true), Ok(Some(api)));
        // re-entering all is fine
        assert_eq!(merge_secret_flags(all, true, all, false), Ok(Some(all)));
        // no blob yet → anything goes
        assert_eq!(merge_secret_flags(none, false, api, false), Ok(Some(api)));
    }

    #[test]
    fn sealing_roundtrip() {
        let sk = crypto_box::SecretKey::generate(&mut rand::rngs::OsRng);
        let pk_b64 = base64::engine::general_purpose::STANDARD.encode(sk.public_key().as_bytes());
        let secrets = SourceSecrets { api_key: Some("k".into()), ..Default::default() };
        let sealed = seal_secrets(&pk_b64, &secrets).unwrap();
        let ct = base64::engine::general_purpose::STANDARD.decode(sealed).unwrap();
        let pt = sk.unseal(&ct).unwrap();
        assert_eq!(serde_json::from_slice::<SourceSecrets>(&pt).unwrap(), secrets);
        assert!(seal_secrets("bad", &secrets).is_err());
    }

    #[test]
    fn base_url_rules() {
        assert_eq!(normalize_base_url("http://sonarr:8989/sonarr/").unwrap(), "http://sonarr:8989/sonarr");
        assert!(normalize_base_url("ftp://x").is_err());
        assert!(normalize_base_url("http://u:p@x").is_err());
        assert!(normalize_base_url("http://x/?a=1").is_err());
    }

    #[test]
    fn instructions_mention_urls() {
        let s = instructions(AppKind::Sonarr, Some("abc"), "conn").join("\n");
        assert!(s.contains("http://conn:8090/hooks/abc"));
        let a = instructions(AppKind::Audiobookshelf, None, "conn").join("\n");
        assert!(a.contains("Apprise API URL: http://conn:8090/notify/<ingest key>"));
        let c = instructions(AppKind::Custom, None, "conn").join("\n");
        assert!(c.contains("http://conn:8090/ntfy"));
        for app in AppKind::ALL {
            assert!(!instructions(app, None, "conn").is_empty(), "{app:?}");
        }
    }
}
