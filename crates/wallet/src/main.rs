/// Dezon Wallet CLI entry point.
///
/// Usage:
///   dezon-wallet keygen --output my_key.json
///   dezon-wallet info --key-file my_key.json
///   dezon-wallet submit-rag "What is the max voltage?" --node http://localhost:8000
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

    let cli = dezon_wallet::wallet::commands::WalletCli::parse();
    dezon_wallet::wallet::commands::execute_command(cli).await
}
