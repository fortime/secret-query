use anyhow::Result;
use clap::Parser;
use secret_query::server::{Server, ServerConfig};
use std::time::Duration;

#[derive(Debug, Parser)]
#[command(version, about = "Daemon for session-aware Secret Service lookup")]
struct Args {
    /// Idle session TTL in seconds.
    #[arg(long, default_value_t = 3600)]
    session_ttl: u64,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();

    let args = Args::parse();
    let server = Server::new(ServerConfig {
        session_ttl: Duration::from_secs(args.session_ttl),
    })
    .await?;

    server.run().await
}
