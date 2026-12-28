//! `arr-apprise-hub` entry point (same as `arr-apprise hub`).

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    hub::run::init_tracing();
    hub::run::run().await
}
