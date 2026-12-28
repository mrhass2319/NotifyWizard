//! `notifywizard-hub` entry point (same as `notifywizard hub`).

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    hub::run::init_tracing();
    hub::run::run().await
}
