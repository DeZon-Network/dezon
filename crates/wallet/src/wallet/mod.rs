/// Wallet module for the Dezon wallet CLI binary.
pub mod commands;

pub use commands::{execute_command, WalletCli, WalletCommands};
