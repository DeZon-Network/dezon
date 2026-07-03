/// Dezon – RAGChain node entry point.
///
/// Usage:
///   dezon-node start --type validator --port 7000 --peer /ip4/127.0.0.1/tcp/7001
///   dezon-node submit-proposal --port 8000 "What is the maximum voltage?"
///   dezon-node status
///   dezon-node index-kb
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
