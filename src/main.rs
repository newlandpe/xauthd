use clap::Parser;
use sea_orm::Database;
use sea_orm_migration::MigratorTrait;
use std::io::IsTerminal;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tracing::info;
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::EnvFilter;
use xauth_core::cli::{Cli, Commands};
use xauth_core::migrator::Migrator;
use xauth_core::transport::rpc::XAuthCoreService;

fn log_filter() -> EnvFilter {
    EnvFilter::builder()
        .with_default_directive(LevelFilter::INFO.into())
        .from_env_lossy()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    if let Commands::Start { daemon, .. } = &cli.command {
        if *daemon {
            let stdout = std::fs::File::create("xauthd.out")?;
            let stderr = std::fs::File::create("xauthd.err")?;

            let daemonize = daemonize::Daemonize::new()
                .working_directory(std::env::current_dir()?)
                .stdout(stdout)
                .stderr(stderr);

            match daemonize.start() {
                Ok(_) => println!("Successfully daemonized! Running in background."),
                Err(e) => {
                    eprintln!("Error daemonizing: {}", e);
                    std::process::exit(1);
                }
            }
        }
    }

    let interactive = matches!(
        &cli.command,
        Commands::Start {
            daemon: false,
            no_tui: false
        }
    ) && std::io::stdin().is_terminal()
        && std::io::stdout().is_terminal();

    let interactive_dashboard = if interactive {
        let dashboard =
            xauth_core::console::Dashboard::new("starting...".to_owned(), "starting...".to_owned());
        tracing_subscriber::fmt()
            .with_env_filter(log_filter())
            .with_ansi(false)
            .without_time()
            .with_writer(dashboard.log_writer())
            .init();
        Some(dashboard)
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(log_filter())
            .init();
        None
    };

    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async_main(cli, interactive_dashboard))
}

async fn async_main(
    cli: Cli,
    interactive_dashboard: Option<xauth_core::console::Dashboard>,
) -> Result<(), Box<dyn std::error::Error>> {
    match &cli.command {
        Commands::Start { .. } => {
            info!("Starting XAuth Core Daemon...");

            let settings = xauth_core::config::Settings::new().unwrap_or_else(|err| {
                tracing::error!(
                    "Failed to load configuration: {}. Please check your xauthd.toml.",
                    err
                );
                std::process::exit(1);
            });

            let dashboard = if let Some(ref d) = interactive_dashboard {
                d.set_addresses(
                    settings.network.web_address.clone(),
                    settings.network.rpc_address.clone(),
                );
                d.clone()
            } else {
                xauth_core::console::Dashboard::new(
                    settings.network.web_address.clone(),
                    settings.network.rpc_address.clone(),
                )
            };

            let db = Database::connect(&settings.database.url).await?;

            info!("Applying database migrations...");
            Migrator::up(&db, None).await?;
            info!("Migrations applied successfully.");
            dashboard.set_db_connected(true);

            let settings_arc = Arc::new(settings.clone());
            let rsa_key = Arc::new(xauth_core::services::jwt::get_or_create_rsa_key(
                &settings_arc.jwt.rsa_private_key_path,
            ));
            let core_service =
                XAuthCoreService::new(db.clone(), settings_arc.clone(), rsa_key).await;

            let rpc_clients = core_service.clients.clone();
            let pending_scopes = core_service.pending_scope_requests.clone();

            let rpc_listener = tokio::net::TcpListener::bind(&settings.network.rpc_address).await?;
            if let Ok(local_addr) = rpc_listener.local_addr() {
                if !local_addr.ip().is_loopback()
                    && settings.network.effective_rpc_secret().is_none()
                {
                    tracing::warn!(
                        "SECURITY WARNING: NDJSON-RPC is listening on non-loopback address {} without network.rpc_secret configured. Set network.rpc_secret or bind to 127.0.0.1.",
                        local_addr
                    );
                }
            }
            info!(
                "XAuth Core NDJSON-RPC listening on {}",
                settings.network.rpc_address
            );
            let rpc_server = xauth_core::transport::rpc::serve_with_dashboard(
                rpc_listener,
                core_service,
                Some(dashboard.clone()),
            );

            let web_app = xauth_core::transport::web::router_with_dashboard(
                db.clone(),
                settings_arc.clone(),
                rpc_clients,
                pending_scopes,
                dashboard.clone(),
            );

            let web_listener = tokio::net::TcpListener::bind(&settings.network.web_address).await?;
            info!(
                "XAuth Web Dashboard listening on {}",
                settings.network.web_address
            );

            let web_server = async {
                axum::serve(
                    web_listener,
                    web_app.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .await
            };

            if interactive_dashboard.is_some() {
                let stop_ui = Arc::new(AtomicBool::new(false));
                let stop_ui_for_thread = stop_ui.clone();
                let dashboard_for_thread = dashboard.clone();
                let cmd_ctx = xauth_core::console::CommandContext {
                    db: db.clone(),
                    settings: settings_arc,
                    runtime: tokio::runtime::Handle::current(),
                };
                let mut ui_task = tokio::task::spawn_blocking(move || {
                    xauth_core::console::run(
                        dashboard_for_thread,
                        stop_ui_for_thread,
                        Some(cmd_ctx),
                    )
                });
                let mut rpc_server = Box::pin(rpc_server);
                let mut web_server = Box::pin(web_server);

                tokio::select! {
                    ui_result = &mut ui_task => {
                        ui_result??;
                    }
                    rpc_result = &mut rpc_server => {
                        stop_ui.store(true, Ordering::Relaxed);
                        let _ = (&mut ui_task).await;
                        rpc_result?;
                    }
                    web_result = &mut web_server => {
                        stop_ui.store(true, Ordering::Relaxed);
                        let _ = (&mut ui_task).await;
                        web_result?;
                    }
                }
            } else {
                let (rpc_res, web_res) = tokio::join!(rpc_server, web_server);
                rpc_res.map_err(|e| Box::new(e) as Box<dyn std::error::Error>)?;
                web_res.map_err(|e| Box::new(e) as Box<dyn std::error::Error>)?;
            }
        }
        Commands::Migrate => {
            let settings = xauth_core::config::Settings::new()?;
            let db = Database::connect(&settings.database.url).await?;
            info!("Applying database migrations...");
            Migrator::up(&db, None).await?;
            info!("Migrations applied successfully.");
        }
        Commands::ConfigCheck => match xauth_core::config::Settings::new() {
            Ok(_) => info!("Configuration syntax is valid."),
            Err(e) => tracing::error!("Configuration error: {}", e),
        },
        Commands::Admin { admin_cmd } => {
            let settings = xauth_core::config::Settings::new()?;
            let db = Database::connect(&settings.database.url).await?;
            xauth_core::cli::admin::run(admin_cmd, db).await?;
        }
    }

    Ok(())
}
