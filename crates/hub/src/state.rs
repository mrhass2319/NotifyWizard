//! Shared application state.

use std::collections::HashMap;
use std::ops::Deref;
use std::sync::{Arc, Mutex};

use rand::RngCore;

use crate::auth::{Limiters, PasswordCfg, PendingLogin};
use crate::config::Config;
use crate::delivery::{DeliveryCtx, SendQuota};
use crate::oidc::{Oidc, OidcPending};
use crate::repo::Repo;
use crate::security::CookieCfg;
use crate::ui::Ui;

pub struct AppInner {
    pub config: Config,
    pub repo: Repo,
    pub ui: Ui,
    pub cookies: CookieCfg,
    pub limiters: Limiters,
    pub pending_logins: Mutex<HashMap<String, PendingLogin>>,
    pub oidc: Option<Oidc>,
    pub oidc_pending: Mutex<HashMap<String, OidcPending>>,
    /// HMAC key for flash cookies (per process; flashes are short-lived).
    pub flash_key: [u8; 32],
    pub passwords: PasswordCfg,
    /// argon2 hash of a random password, verified for unknown users so
    /// response timing does not reveal account existence.
    pub dummy_hash: String,
    pub delivery: DeliveryCtx,
    /// Effective setup token (configured or generated at startup).
    pub setup_token: Mutex<Option<String>>,
    /// Internal CA certificate (PEM) when the built-in HTTPS server uses `internal` mode.
    pub tls_ca_pem: std::sync::OnceLock<String>,
}

#[derive(Clone)]
pub struct AppState(pub Arc<AppInner>);

impl Deref for AppState {
    type Target = AppInner;
    fn deref(&self) -> &AppInner {
        &self.0
    }
}

impl AppState {
    pub fn new(
        config: Config,
        repo: Repo,
        passwords: PasswordCfg,
        resend_base_url: Option<String>,
    ) -> anyhow::Result<Self> {
        let mut flash_key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut flash_key);
        let dummy_hash = passwords.hash_blocking(&crate::util::random_token())?;
        let oidc = config.oidc.clone().map(|o| Oidc::new(o, &config));
        let cookies = CookieCfg { secure: !config.insecure_cookies };
        let setup_token = config.setup_token.clone();
        Ok(AppState(Arc::new(AppInner {
            ui: Ui::new()?,
            cookies,
            limiters: Limiters::default(),
            pending_logins: Mutex::new(HashMap::new()),
            oidc,
            oidc_pending: Mutex::new(HashMap::new()),
            flash_key,
            passwords,
            dummy_hash,
            delivery: DeliveryCtx {
                repo: repo.clone(),
                quota: Arc::new(SendQuota::default()),
                resend_base_url,
                resend_cache: Arc::default(),
            },
            setup_token: Mutex::new(setup_token),
            tls_ca_pem: std::sync::OnceLock::new(),
            repo,
            config,
        })))
    }

    pub fn origin(&self) -> String {
        self.config.origin()
    }
}
