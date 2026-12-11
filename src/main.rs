use blind_auth::broker::BlindAuthBroker;
use blind_auth::daemon;
use blind_auth::mcp;
use blind_auth::policy::Config;
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(
    name = "blind-auth",
    version,
    about = "Universal local-first zero-knowledge blind auth broker for AI browser agents"
)]
struct Cli {
    /// Optional explicit path to config.toml
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// Optional explicit browser user-data-dir (e.g. Brave's User Data directory)
    #[arg(long, global = true)]
    user_data_dir: Option<PathBuf>,

    /// Optional explicit CDP browser URL (e.g. http://127.0.0.1:9222)
    #[arg(long, global = true)]
    browser_url: Option<String>,

    /// Preferred browser driver: auto | extension | cdp
    #[arg(long, global = true)]
    driver: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run as an MCP JSON-RPC 2.0 stdio server (Antigravity, Claude Cowork, Claude Code, Cursor)
    Mcp,
    /// Run the local authenticated IPC daemon for the universal MV3 WebExtension
    Daemon {
        #[arg(long)]
        lock_file: Option<PathBuf>,
    },
    /// Run as a browser Native Messaging host (invoked automatically by Brave/Chrome/Edge/Firefox)
    Nmh {
        #[arg(long)]
        lock_file: Option<PathBuf>,
    },
    /// Inspect detected vault providers, connected browser drivers, circuit breakers, and audit tail
    Status {
        #[arg(long, default_value_t = 10)]
        audit_limit: usize,
    },
    /// List opaque account handles matching the active browser tab's verified origin
    List {
        #[arg(long)]
        page: Option<String>,
        #[arg(long)]
        origin: Option<String>,
    },
    /// Perform an atomic zero-knowledge sign-in on the active browser tab
    SignIn {
        /// Opaque handle from `list`, or exact account email/login to match automatically
        #[arg(long)]
        handle: Option<String>,
        /// Match account by login/email on the active tab (zero-step convenience for CLI scripts)
        #[arg(long)]
        account: Option<String>,
        #[arg(long)]
        page: Option<String>,
        #[arg(long)]
        origin: Option<String>,
        #[arg(long, default_value_t = true)]
        auto_otp: bool,
    },
    /// Fill a fresh TOTP 2FA code on the active browser tab
    FillOtp {
        #[arg(long)]
        handle: String,
        #[arg(long)]
        page: Option<String>,
        #[arg(long)]
        origin: Option<String>,
    },
    /// Poll configured email inbox(es) for a fresh OTP code or origin-pinned magic link and complete sign-in
    FillEmailOtp {
        #[arg(long)]
        account: Option<String>,
        #[arg(long)]
        page: Option<String>,
        #[arg(long)]
        origin: Option<String>,
        #[arg(long, default_value_t = 90)]
        lookback_secs: u64,
    },
    /// Trigger vault sync across all available password managers
    Sync,
    /// Generate a starter config.toml at the default user config path
    InitConfig {
        #[arg(long)]
        force: bool,
    },
    /// Register the Native Messaging host manifest for Brave, Chrome, Edge, and Firefox
    InstallExtension {
        /// Loaded Chrome/Brave/Edge extension ID (from brave://extensions or chrome://extensions)
        #[arg(long)]
        extension_id: Option<String>,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Always log to stderr so MCP stdio / Native Messaging stdout stays 100% pure JSON.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let cli = Cli::parse();

    let mut cfg = Config::load(cli.config.as_deref())?;
    if let Some(dir) = cli.user_data_dir {
        cfg.browser.user_data_dir = Some(dir);
    }
    if let Some(url) = cli.browser_url {
        cfg.browser.browser_url = Some(url);
    }
    if let Some(drv) = cli.driver {
        cfg.browser.driver = drv;
    }

    match cli.command {
        Commands::Mcp => {
            let broker = Arc::new(BlindAuthBroker::from_config(cfg));
            mcp::run_stdio_server(broker).await?;
        }
        Commands::Daemon { lock_file } => {
            daemon::run_daemon(lock_file).await?;
        }
        Commands::Nmh { lock_file } => {
            daemon::run_native_messaging_host(lock_file).await?;
        }
        Commands::Status { audit_limit } => {
            let broker = BlindAuthBroker::from_config(cfg);
            let st = broker.status(audit_limit).await;
            println!("{}", serde_json::to_string_pretty(&st)?);
        }
        Commands::List { page, origin } => {
            let broker = BlindAuthBroker::from_config(cfg);
            let res = broker
                .list_accounts(page.as_deref(), origin.as_deref())
                .await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Commands::SignIn {
            handle,
            account,
            page,
            origin,
            auto_otp,
        } => {
            let broker = BlindAuthBroker::from_config(cfg);
            let resolved_handle = match handle {
                Some(h) => h,
                None => {
                    let listed = broker
                        .list_accounts(page.as_deref(), origin.as_deref())
                        .await?;
                    if let Some(acct) = account {
                        let acct_lc = acct.to_ascii_lowercase();
                        listed
                            .accounts
                            .into_iter()
                            .find(|a| a.login.to_ascii_lowercase() == acct_lc)
                            .map(|a| a.handle)
                            .ok_or_else(|| {
                                anyhow::anyhow!(
                                    "no matching account '{acct}' found for origin {}",
                                    listed.origin
                                )
                            })?
                    } else if listed.accounts.len() == 1 {
                        listed.accounts[0].handle.clone()
                    } else {
                        anyhow::bail!(
                            "found {} accounts for {}; pass --account <email> or --handle <id>",
                            listed.accounts.len(),
                            listed.origin
                        );
                    }
                }
            };
            let res = broker
                .sign_in(
                    &resolved_handle,
                    page.as_deref(),
                    origin.as_deref(),
                    auto_otp,
                )
                .await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Commands::FillOtp {
            handle,
            page,
            origin,
        } => {
            let broker = BlindAuthBroker::from_config(cfg);
            let res = broker
                .fill_otp(&handle, page.as_deref(), origin.as_deref())
                .await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Commands::FillEmailOtp {
            account,
            page,
            origin,
            lookback_secs,
        } => {
            let broker = BlindAuthBroker::from_config(cfg);
            let res = broker
                .fill_email_otp(
                    account.as_deref(),
                    page.as_deref(),
                    origin.as_deref(),
                    lookback_secs,
                )
                .await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
        Commands::Sync => {
            let broker = BlindAuthBroker::from_config(cfg);
            let results = broker.sync_vaults().await;
            println!("{}", serde_json::to_string_pretty(&results)?);
        }
        Commands::InitConfig { force } => {
            let path = cli.config.unwrap_or_else(Config::default_config_path);
            if path.exists() && !force {
                anyhow::bail!(
                    "config already exists at {} (pass --force to overwrite)",
                    path.display()
                );
            }
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let sample = toml::to_string_pretty(&Config::default())?;
            std::fs::write(&path, sample)?;
            println!("Wrote starter config to {}", path.display());
        }
        Commands::InstallExtension { extension_id } => {
            let paths = daemon::install_extension_manifests(extension_id.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&paths)?);
        }
    }

    Ok(())
}
