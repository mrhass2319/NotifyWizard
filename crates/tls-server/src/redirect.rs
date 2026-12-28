//! Plain-HTTP listener that only redirects to the HTTPS origin. It never
//! reflects the request's Host header (no open redirect) and serves nothing.

use std::convert::Infallible;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Empty;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

const MAX_CONNECTIONS: usize = 256;

/// Build the redirect target: `origin` + the request path/query if it is a
/// plain origin-form path, otherwise `origin/`.
pub(crate) fn target(origin: &str, path_and_query: Option<&str>) -> String {
    let origin = origin.trim_end_matches('/');
    match path_and_query {
        Some(p) if p.starts_with('/') && !p.starts_with("//") && !p.contains('\\') && p.len() <= 2048 => {
            format!("{origin}{p}")
        }
        _ => format!("{origin}/"),
    }
}

/// Serve 308 redirects to `https_origin` until `shutdown` resolves.
pub async fn serve_redirect(
    listener: TcpListener,
    https_origin: String,
    shutdown: impl Future<Output = ()>,
) -> std::io::Result<()> {
    let origin: Arc<str> = https_origin.into();
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    tokio::pin!(shutdown);
    loop {
        let (tcp, _) = tokio::select! {
            r = listener.accept() => match r {
                Ok(v) => v,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            () = &mut shutdown => return Ok(()),
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else { continue };
        let origin = origin.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let svc = service_fn(move |req: http::Request<Incoming>| {
                let loc = target(&origin, req.uri().path_and_query().map(|p| p.as_str()));
                async move {
                    let mut res = http::Response::new(Empty::<Bytes>::new());
                    *res.status_mut() = http::StatusCode::PERMANENT_REDIRECT;
                    if let Ok(v) = http::HeaderValue::from_str(&loc) {
                        res.headers_mut().insert(http::header::LOCATION, v);
                    }
                    res.headers_mut().insert(http::header::CONNECTION, http::HeaderValue::from_static("close"));
                    Ok::<_, Infallible>(res)
                }
            });
            let conn = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(5))
                .keep_alive(false)
                .max_buf_size(16 * 1024)
                .serve_connection(TokioIo::new(tcp), svc);
            let _ = tokio::time::timeout(Duration::from_secs(10), conn).await;
        });
    }
}
