//! Operator / SecOps / AI-Agent CLI binary (`rgnixctl`).
//!
//! Exposes offline verification, RGL/Wasm compiler & LSP, MCP stdio server, SecurityPolicy
//! management, configuration migration, history secret purging, and replica wait commands.

use anyhow::Result;
use clap::Parser;

fn main() -> Result<()> {
    let cli = rgnix::cli::Cli::parse();
    rgnix::cli::run(cli)
}
