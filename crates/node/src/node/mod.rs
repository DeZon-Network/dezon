/// Node runtime module – manages P2P swarm, consensus, and multi-chain operation.
///
/// Sub-modules:
/// - [`chain_instance`] – per-chain runtime (blockchain + consensus components)
/// - [`runtime`] – main event loop (P2P + consensus ticks + CLI commands)
/// - [`full`] – full node wrapper
/// - [`light`] – light node wrapper
/// - [`validator`] – validator node wrapper
pub mod chain_instance;
pub mod full;
pub mod light;
pub mod runtime;
pub mod validator;
