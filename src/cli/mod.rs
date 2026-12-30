pub mod admin;

use admin::AdminCommands;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(author, version, about, long_about = None)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Starts the XAuth Core Daemon (NDJSON-RPC and Web servers)
    Start {
        #[arg(short, long)]
        daemon: bool,
        /// Run without the interactive terminal dashboard
        #[arg(long)]
        no_tui: bool,
    },
    /// Manually applies database migrations
    Migrate,
    /// Checks the xauthd.toml configuration for errors
    ConfigCheck,
    /// Administrative commands
    Admin {
        #[command(subcommand)]
        admin_cmd: AdminCommands,
    },
}
