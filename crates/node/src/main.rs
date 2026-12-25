/// Dezon – node entry point.
///
/// Usage:
///   dezon-node genesis --treasury-config treasury.json --data-dir ./data
///   dezon-node start --node-type validator --port 7000 --peer /ip4/127.0.0.1/tcp/7001
///   dezon-node status
use clap::Parser;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Initialize tracing
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("DEZON_LOG")
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(true)
        .init();

    let cli = dezon_node::cli::commands::Cli::parse();
    dezon_node::cli::commands::execute_command(cli).await
}
