//! `arr-apprise-connector` entry point (same as `arr-apprise connector`).

#[tokio::main]
async fn main() {
    connector::init_tracing();
    if let Err(e) = connector::run(std::env::args().skip(1).collect()).await {
        tracing::error!("fatal: {e:#}");
        std::process::exit(1);
    }
}
