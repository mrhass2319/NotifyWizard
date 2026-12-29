//! HTTP layer: router, errors and handlers.

use std::time::Duration;

use axum::extract::DefaultBodyLimit;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use tower_http::timeout::TimeoutLayer;

use crate::state::AppState;

pub mod admin;
pub mod assets;
pub mod connections;
pub mod connector_api;
pub mod dashboard;
pub mod deliveries;
pub mod destinations;
pub mod newsletters;
pub mod public;
pub mod recipient_lists;
pub mod resend;
pub mod resend_hook;
pub mod rules;
pub mod templates_ui;
#[cfg(test)]
mod tests_v2;
pub mod url_builder;

pub const FORM_LIMIT: usize = 64 * 1024;
pub const TEMPLATE_FORM_LIMIT: usize = 256 * 1024;
pub const API_LIMIT: usize = 1024 * 1024;
pub const WEBHOOK_LIMIT: usize = 256 * 1024;

#[derive(Debug)]
pub enum AppError {
    NotFound,
    Forbidden,
    Csrf,
    /// Browser origin differs from `NOTIFYWIZARD_PUBLIC_URL`.
    WrongOrigin {
        expected: String,
        seen: String,
    },
    BadRequest(String),
    TooMany,
    Internal(anyhow::Error),
}

impl From<objstore::StoreError> for AppError {
    fn from(e: objstore::StoreError) -> Self {
        AppError::Internal(e.into())
    }
}

impl From<anyhow::Error> for AppError {
    fn from(e: anyhow::Error) -> Self {
        AppError::Internal(e)
    }
}

impl From<minijinja::Error> for AppError {
    fn from(e: minijinja::Error) -> Self {
        AppError::Internal(anyhow::anyhow!("template: {e:#}"))
    }
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

pub fn error_page(status: StatusCode, title: &str, msg: &str) -> Response {
    let body = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>{t}</title><link rel=\"stylesheet\" href=\"/static/app.css?v={v}\"></head><body class=\"public\"><main class=\"auth-card card\"><h1>{t}</h1><p>{m}</p><p><a class=\"btn\" href=\"/\">Back to dashboard</a></p></main></body></html>",
        t = escape(title),
        m = escape(msg),
        v = env!("CARGO_PKG_VERSION")
    );
    crate::ui::html_status(status, body)
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        match self {
            AppError::NotFound => error_page(StatusCode::NOT_FOUND, "Not found", "That page or record does not exist."),
            AppError::Forbidden => error_page(
                StatusCode::FORBIDDEN,
                "Not allowed",
                "Your role in this workspace does not permit this action.",
            ),
            AppError::Csrf => error_page(
                StatusCode::FORBIDDEN,
                "Request blocked",
                "The form could not be verified (missing or invalid security token, or cross-site request). Reload the page and try again.",
            ),
            AppError::WrongOrigin { expected, seen } => error_page(
                StatusCode::FORBIDDEN,
                "Request blocked",
                &format!(
                    "This hub only accepts forms submitted from {expected} (its NOTIFYWIZARD_PUBLIC_URL), but this page was opened at {seen}. Open {expected} instead, or change NOTIFYWIZARD_PUBLIC_URL to the address you use and restart the hub."
                ),
            ),
            AppError::BadRequest(m) => error_page(StatusCode::BAD_REQUEST, "Invalid request", &m),
            AppError::TooMany => error_page(
                StatusCode::TOO_MANY_REQUESTS,
                "Too many attempts",
                "Too many attempts. Please wait a few minutes and try again.",
            ),
            AppError::Internal(e) => {
                tracing::error!(error = %format!("{e:#}"), "internal error");
                error_page(StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong", "An internal error occurred.")
            }
        }
    }
}

pub type AppResult<T = Response> = Result<T, AppError>;

async fn healthz() -> &'static str {
    "ok"
}

async fn not_found() -> AppError {
    AppError::NotFound
}

pub fn router(state: AppState) -> Router {
    use shared_types::protocol::{CONFIG_PATH, ENROLL_PATH, EVENTS_PATH, STATUS_PATH};

    let api = Router::new()
        .route(ENROLL_PATH, post(connector_api::enroll))
        .route(CONFIG_PATH, get(connector_api::config))
        .route(EVENTS_PATH, post(connector_api::events))
        .route(STATUS_PATH, post(connector_api::status))
        .route(
            shared_types::protocol::NEWSLETTER_PATH,
            post(connector_api::newsletter_report).layer(DefaultBodyLimit::max(connector_api::NEWSLETTER_LIMIT)),
        )
        .layer(DefaultBodyLimit::max(API_LIMIT));

    let hooks = Router::new()
        .route("/webhooks/resend/{ws_id}", post(resend_hook::resend_webhook))
        .layer(DefaultBodyLimit::max(WEBHOOK_LIMIT));

    let ui = Router::new()
        .route("/setup", get(public::setup_page).post(public::setup_submit))
        .route("/login", get(public::login_page).post(public::login_submit))
        .route("/login/totp", get(public::totp_page).post(public::totp_submit))
        .route("/logout", post(public::logout))
        .route("/auth/oidc/start", get(public::oidc_start))
        .route(crate::oidc::CALLBACK_PATH, get(public::oidc_callback))
        .route("/invite/{token}", get(public::invite_page).post(public::invite_submit))
        .route("/workspace/switch", post(public::switch_workspace))
        .route("/", get(dashboard::dashboard))
        .route("/connections", get(connections::page))
        .route("/connections/enroll", post(connections::create_enrollment))
        .route("/connections/connectors/{id}/revoke", post(connections::revoke_connector))
        .route("/connections/sources/new", get(connections::new_source))
        .route("/connections/sources", post(connections::create_source))
        .route("/connections/sources/{id}", get(connections::edit_source).post(connections::update_source))
        .route("/connections/sources/{id}/delete", post(connections::delete_source))
        .route("/destinations", get(destinations::list).post(destinations::create))
        .route("/destinations/new", get(destinations::new_form))
        .route("/destinations/{id}", get(destinations::edit).post(destinations::update))
        .route("/destinations/{id}/delete", post(destinations::delete))
        .route("/destinations/{id}/test", post(destinations::test_send))
        .route("/recipient-lists", get(recipient_lists::list).post(recipient_lists::create))
        .route("/recipient-lists/new", get(recipient_lists::new_form))
        .route("/recipient-lists/{id}", get(recipient_lists::edit).post(recipient_lists::update))
        .route("/recipient-lists/{id}/delete", post(recipient_lists::delete))
        .route("/resend", get(resend::overview))
        .route("/resend/webhook", post(resend::register_webhook))
        .route("/newsletters", get(newsletters::list).post(newsletters::create))
        .route("/newsletters/new", get(newsletters::new_page))
        .route("/newsletters/preview", post(newsletters::preview_form))
        .route("/newsletters/{id}", get(newsletters::edit_page).post(newsletters::update))
        .route("/newsletters/{id}/delete", post(newsletters::delete))
        .route("/newsletters/{id}/send", post(newsletters::send_now))
        .route("/newsletters/{id}/preview", get(newsletters::preview_saved))
        .route("/newsletters/{id}/runs/{key}", get(newsletters::run_page))
        .route("/newsletters/{id}/runs/{key}/preview", get(newsletters::run_preview))
        .route("/url-builder", get(url_builder::index))
        .route("/url-builder/{service_id}", get(url_builder::service).post(url_builder::service_post))
        .route("/rules", get(rules::list).post(rules::create))
        .route("/rules/new", get(rules::new_form))
        .route("/rules/{id}", get(rules::edit).post(rules::update))
        .route("/rules/{id}/delete", post(rules::delete))
        .route("/templates", get(templates_ui::list))
        .route("/templates/customize", post(templates_ui::customize))
        .route(
            "/templates/preview",
            post(templates_ui::preview_draft).layer(DefaultBodyLimit::max(TEMPLATE_FORM_LIMIT)),
        )
        .route("/templates/builtin/{key}", get(templates_ui::view_builtin))
        .route("/templates/builtin/{key}/preview.html", get(templates_ui::preview_builtin))
        .route(
            "/templates/{id}",
            get(templates_ui::edit).post(templates_ui::save).layer(DefaultBodyLimit::max(TEMPLATE_FORM_LIMIT)),
        )
        .route("/templates/{id}/delete", post(templates_ui::delete))
        .route("/templates/{id}/restore", post(templates_ui::restore))
        .route("/templates/{id}/preview.html", get(templates_ui::preview_custom))
        .route("/deliveries", get(deliveries::list))
        .route("/deliveries/{day}/{id}", get(deliveries::detail))
        .route("/deliveries/{day}/{id}/replay", post(deliveries::replay))
        .route("/audit", get(admin::audit))
        .route("/members", get(admin::members))
        .route("/members/invite", post(admin::invite))
        .route("/members/{user_id}/role", post(admin::change_role))
        .route("/members/{user_id}/remove", post(admin::remove_member))
        .route("/settings", get(admin::settings_page).post(admin::settings_save))
        .route("/settings/health", post(admin::health_save))
        .layer(DefaultBodyLimit::max(FORM_LIMIT));

    let hsts = state.config.is_https();
    Router::new()
        .route("/healthz", get(healthz))
        .route("/static/app.css", get(assets::app_css))
        .route("/static/icons/{file}", get(assets::icon))
        .merge(api)
        .merge(hooks)
        .merge(ui)
        .fallback(not_found)
        .with_state(state)
        .layer(TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, Duration::from_secs(30)))
        .layer(axum::middleware::from_fn_with_state(hsts, crate::security::security_headers))
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_health;
#[cfg(test)]
mod tests_resend;
#[cfg(test)]
mod tests_ui;
