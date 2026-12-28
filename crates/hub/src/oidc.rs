//! OpenID Connect login (authorization code + PKCE + nonce).

use std::time::{Duration, Instant};

use anyhow::{anyhow, Context};
use chrono::{DateTime, Utc};
use openidconnect::core::{CoreAuthenticationFlow, CoreClient, CoreProviderMetadata};
use openidconnect::{
    AccessTokenHash, AuthorizationCode, ClientId, ClientSecret, CsrfToken, IssuerUrl, Nonce, OAuth2TokenResponse,
    PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope, TokenResponse,
};

use crate::config::{Config, OidcConfig};

pub const OIDC_COOKIE: &str = "aa_oidc";
pub const CALLBACK_PATH: &str = "/auth/oidc/callback";

pub struct Oidc {
    pub cfg: OidcConfig,
    redirect: String,
    http: openidconnect::reqwest::Client,
    meta: tokio::sync::Mutex<Option<(Instant, CoreProviderMetadata)>>,
}

#[derive(Clone)]
pub struct OidcPending {
    pub pkce_verifier: String,
    pub nonce: String,
    pub invite_token: Option<String>,
    pub expires_at: DateTime<Utc>,
}

pub struct OidcIdentity {
    pub issuer: String,
    pub subject: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub name: Option<String>,
}

impl Oidc {
    pub fn new(cfg: OidcConfig, config: &Config) -> Self {
        let http = openidconnect::reqwest::Client::builder()
            .redirect(openidconnect::reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_default();
        Self {
            cfg,
            redirect: format!("{}{}", config.origin(), CALLBACK_PATH),
            http,
            meta: tokio::sync::Mutex::new(None),
        }
    }

    async fn metadata(&self) -> anyhow::Result<CoreProviderMetadata> {
        let mut guard = self.meta.lock().await;
        if let Some((at, m)) = guard.as_ref() {
            if at.elapsed() < Duration::from_secs(3600) {
                return Ok(m.clone());
            }
        }
        let issuer = IssuerUrl::new(self.cfg.issuer.clone()).context("invalid OIDC issuer URL")?;
        let m = CoreProviderMetadata::discover_async(issuer, &self.http)
            .await
            .map_err(|e| anyhow!("OIDC discovery failed: {e}"))?;
        *guard = Some((Instant::now(), m.clone()));
        Ok(m)
    }

    /// Returns (authorization URL, state, pending record).
    pub async fn start(&self, invite_token: Option<String>) -> anyhow::Result<(String, String, OidcPending)> {
        let meta = self.metadata().await?;
        let client = CoreClient::from_provider_metadata(
            meta,
            ClientId::new(self.cfg.client_id.clone()),
            self.cfg.client_secret.clone().map(ClientSecret::new),
        )
        .set_redirect_uri(RedirectUrl::new(self.redirect.clone())?);
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let (url, state, nonce) = client
            .authorize_url(CoreAuthenticationFlow::AuthorizationCode, CsrfToken::new_random, Nonce::new_random)
            .add_scope(Scope::new("email".into()))
            .add_scope(Scope::new("profile".into()))
            .set_pkce_challenge(challenge)
            .url();
        Ok((
            url.to_string(),
            state.secret().clone(),
            OidcPending {
                pkce_verifier: verifier.secret().clone(),
                nonce: nonce.secret().clone(),
                invite_token,
                expires_at: crate::util::now() + chrono::Duration::minutes(10),
            },
        ))
    }

    pub async fn finish(&self, code: String, pending: &OidcPending) -> anyhow::Result<OidcIdentity> {
        let meta = self.metadata().await?;
        let client = CoreClient::from_provider_metadata(
            meta,
            ClientId::new(self.cfg.client_id.clone()),
            self.cfg.client_secret.clone().map(ClientSecret::new),
        )
        .set_redirect_uri(RedirectUrl::new(self.redirect.clone())?);
        let token = client
            .exchange_code(AuthorizationCode::new(code))?
            .set_pkce_verifier(PkceCodeVerifier::new(pending.pkce_verifier.clone()))
            .request_async(&self.http)
            .await
            .map_err(|e| anyhow!("token exchange failed: {e}"))?;
        let id_token = token.id_token().ok_or_else(|| anyhow!("provider returned no ID token"))?;
        let verifier = client.id_token_verifier();
        let nonce = Nonce::new(pending.nonce.clone());
        let claims = id_token.claims(&verifier, &nonce).map_err(|e| anyhow!("invalid ID token: {e}"))?;
        if let Some(expected) = claims.access_token_hash() {
            let actual = AccessTokenHash::from_token(
                token.access_token(),
                id_token.signing_alg().map_err(|e| anyhow!("{e}"))?,
                id_token.signing_key(&verifier).map_err(|e| anyhow!("{e}"))?,
            )
            .map_err(|e| anyhow!("{e}"))?;
            if actual != *expected {
                return Err(anyhow!("access token hash mismatch"));
            }
        }
        Ok(OidcIdentity {
            issuer: claims.issuer().as_str().to_owned(),
            subject: claims.subject().as_str().to_owned(),
            email: claims.email().map(|e| e.as_str().to_lowercase()),
            email_verified: claims.email_verified().unwrap_or(false),
            name: claims.name().and_then(|n| n.get(None)).map(|n| n.as_str().to_owned()),
        })
    }
}
