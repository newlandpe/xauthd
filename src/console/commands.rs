use crate::cli::admin;
use crate::config::Settings;
use crate::console::state::{ActivitySeverity, Snapshot};
use crate::console::Dashboard;
use crate::db::UserRepository;
use sea_orm::DatabaseConnection;
use std::sync::mpsc;
use std::sync::Arc;

pub const KNOWN_COMMANDS: &[&str] = &[
    "help",
    "status",
    "servers",
    "user",
    "unban",
    "ban",
    "reset-password",
    "create-oauth-client",
    "clear",
    "stop",
];

#[derive(Clone)]
pub struct CommandContext {
    pub db: DatabaseConnection,
    pub settings: Arc<Settings>,
    pub runtime: tokio::runtime::Handle,
}

pub enum CommandOutcome {
    Handled(String),
    AsyncDispatched(String),
    Clear,
    Stop,
    Error(String),
}

pub fn parse_args(input: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut has_token = false;

    for ch in input.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            has_token = true;
            continue;
        }
        match quote {
            Some(q) => {
                if ch == '\\' {
                    escaped = true;
                } else if ch == q {
                    quote = None;
                } else {
                    current.push(ch);
                }
                has_token = true;
            }
            None => {
                if ch.is_whitespace() {
                    if has_token {
                        args.push(std::mem::take(&mut current));
                        has_token = false;
                    }
                } else if ch == '"' || ch == '\'' {
                    quote = Some(ch);
                    has_token = true;
                } else {
                    current.push(ch);
                    has_token = true;
                }
            }
        }
    }

    if has_token {
        args.push(current);
    }

    args
}

pub fn redact_command(raw: &str) -> String {
    let trimmed = raw.trim();
    let args = parse_args(trimmed);
    if args.len() >= 3 && args[0].eq_ignore_ascii_case("reset-password") {
        let mut redacted = format!("{} {}", args[0], args[1]);
        redacted.push_str(" ***");
        if args.len() > 3 {
            for extra in &args[3..] {
                redacted.push(' ');
                redacted.push_str(extra);
            }
        }
        redacted
    } else {
        trimmed.to_owned()
    }
}

pub fn complete_command(input: &str) -> Option<String> {
    let trimmed = input.trim_start();
    if trimmed.contains(char::is_whitespace) {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let matches: Vec<&str> = KNOWN_COMMANDS
        .iter()
        .copied()
        .filter(|cmd| cmd.starts_with(&lower))
        .collect();
    match matches.as_slice() {
        [] => None,
        [single] => Some((*single).to_owned()),
        many => {
            let mut prefix = many[0].to_owned();
            for cmd in &many[1..] {
                let common_len = prefix
                    .chars()
                    .zip(cmd.chars())
                    .take_while(|(a, b)| a == b)
                    .map(|(c, _)| c.len_utf8())
                    .sum();
                prefix.truncate(common_len);
            }
            (prefix.len() > lower.len()).then_some(prefix)
        }
    }
}

pub fn command_hint(input: &str) -> &'static str {
    let trimmed = input.trim_start();
    if input.is_empty() {
        return "help | status | servers | user | unban | ban | reset-password | create-oauth-client | clear | stop";
    }
    if trimmed.is_empty() {
        return "";
    }
    let lower = trimmed.to_ascii_lowercase();
    let first = lower.split_whitespace().next().unwrap_or("");
    let has_space = trimmed.contains(char::is_whitespace);

    match first {
        "user" => {
            if has_space {
                ""
            } else {
                " <username>"
            }
        }
        "unban" => {
            if has_space {
                ""
            } else {
                " <username>"
            }
        }
        "ban" => {
            if has_space {
                ""
            } else {
                " <username>"
            }
        }
        "reset-password" => {
            if has_space {
                ""
            } else {
                " <username> <new_password>"
            }
        }
        "create-oauth-client" => {
            if has_space {
                ""
            } else {
                " <name> <redirect_uri>"
            }
        }
        _ if !has_space => {
            let mut matched = KNOWN_COMMANDS
                .iter()
                .copied()
                .filter(|cmd| cmd.starts_with(&lower));
            if let Some(cmd) = matched.next() {
                if matched.next().is_none() {
                    return &cmd[lower.len()..];
                }
            }
            ""
        }
        _ => "",
    }
}

pub fn dispatch(
    raw: &str,
    dashboard: &Dashboard,
    snapshot: &Snapshot,
    ctx: Option<&CommandContext>,
    toast_tx: &mpsc::Sender<(String, bool)>,
) -> CommandOutcome {
    let args = parse_args(raw);
    let Some(cmd) = args.first().map(|s| s.to_ascii_lowercase()) else {
        return CommandOutcome::Handled(String::new());
    };

    let redacted = redact_command(raw);
    dashboard.record_command(format!("> {redacted}"), ActivitySeverity::Info);

    match cmd.as_str() {
        "help" | "?" => {
            let msg = "Commands: help, status, servers, user <name>, unban <name>, ban <name>, reset-password <name> <pass>, create-oauth-client <name> <uri>, clear, stop";
            dashboard.record_command(msg.to_owned(), ActivitySeverity::Ok);
            CommandOutcome::Handled("Listed available commands".to_owned())
        }
        "status" => {
            let msg = format!(
                "uptime={} · db={} · servers={} · http={} ({} err) · rpc={} ({} err)",
                crate::console::state::format_duration(snapshot.elapsed),
                if snapshot.db_connected {
                    "ok"
                } else {
                    "connecting"
                },
                snapshot.connected_servers.len(),
                snapshot.http_total,
                snapshot.http_errors,
                snapshot.rpc_total,
                snapshot.rpc_errors
            );
            dashboard.record_command(msg.clone(), ActivitySeverity::Ok);
            CommandOutcome::Handled(msg)
        }
        "servers" => {
            let msg = if snapshot.connected_servers.is_empty() {
                "No servers currently connected".to_owned()
            } else {
                format!(
                    "Connected servers ({}): {}",
                    snapshot.connected_servers.len(),
                    snapshot.connected_servers.join(", ")
                )
            };
            dashboard.record_command(msg.clone(), ActivitySeverity::Ok);
            CommandOutcome::Handled(msg)
        }
        "clear" => CommandOutcome::Clear,
        "stop" | "quit" | "exit" => CommandOutcome::Stop,
        "user" => {
            let Some(username) = args.get(1).cloned() else {
                let err = "Usage: user <username>".to_owned();
                dashboard.record_command(err.clone(), ActivitySeverity::Error);
                return CommandOutcome::Error(err);
            };
            let Some(ctx) = ctx else {
                let err = "Database context unavailable".to_owned();
                dashboard.record_command(err.clone(), ActivitySeverity::Error);
                return CommandOutcome::Error(err);
            };
            let db = ctx.db.clone();
            let dash = dashboard.clone();
            let tx = toast_tx.clone();
            let status = format!("Looking up '{username}'...");
            ctx.runtime.spawn(async move {
                let repo = UserRepository::new(db);
                match repo.get_user_by_name(&username).await {
                    Ok(Some(user)) => {
                        let msg = format!(
                            "user '{}' id={} banned={} fails={} 2fa={} ip={}",
                            user.username,
                            user.id,
                            user.is_banned,
                            user.failed_attempts,
                            user.totp_secret.is_some(),
                            user.last_ip.as_deref().unwrap_or("-")
                        );
                        dash.record_command(msg.clone(), ActivitySeverity::Ok);
                        let _ = tx.send((format!("Loaded user '{}'", user.username), false));
                    }
                    Ok(None) => {
                        let msg = format!("User '{username}' not found");
                        dash.record_command(msg.clone(), ActivitySeverity::Warn);
                        let _ = tx.send((msg, true));
                    }
                    Err(e) => {
                        let msg = format!("Failed to fetch user '{username}': {e}");
                        dash.record_command(msg.clone(), ActivitySeverity::Error);
                        let _ = tx.send((msg, true));
                    }
                }
            });
            CommandOutcome::AsyncDispatched(status)
        }
        "unban" | "ban" => {
            let banned = cmd == "ban";
            let Some(username) = args.get(1).cloned() else {
                let err = format!("Usage: {cmd} <username>");
                dashboard.record_command(err.clone(), ActivitySeverity::Error);
                return CommandOutcome::Error(err);
            };
            let Some(ctx) = ctx else {
                let err = "Database context unavailable".to_owned();
                dashboard.record_command(err.clone(), ActivitySeverity::Error);
                return CommandOutcome::Error(err);
            };
            let db = ctx.db.clone();
            let dash = dashboard.clone();
            let tx = toast_tx.clone();
            let verb = if banned { "banned" } else { "unbanned" };
            let status = format!("Updating '{username}'...");
            ctx.runtime.spawn(async move {
                match admin::set_user_banned(&db, &username, banned).await {
                    Ok(true) => {
                        let msg = format!("Player '{username}' {verb}");
                        dash.record_command(msg.clone(), ActivitySeverity::Ok);
                        let _ = tx.send((msg, false));
                    }
                    Ok(false) => {
                        let msg = format!("User '{username}' not found");
                        dash.record_command(msg.clone(), ActivitySeverity::Warn);
                        let _ = tx.send((msg, true));
                    }
                    Err(e) => {
                        let msg = format!("Failed to {cmd} '{username}': {e}");
                        dash.record_command(msg.clone(), ActivitySeverity::Error);
                        let _ = tx.send((msg, true));
                    }
                }
            });
            CommandOutcome::AsyncDispatched(status)
        }
        "reset-password" => {
            let (Some(username), Some(new_password)) = (args.get(1).cloned(), args.get(2).cloned())
            else {
                let err = "Usage: reset-password <username> <new_password>".to_owned();
                dashboard.record_command(err.clone(), ActivitySeverity::Error);
                return CommandOutcome::Error(err);
            };
            let Some(ctx) = ctx else {
                let err = "Database context unavailable".to_owned();
                dashboard.record_command(err.clone(), ActivitySeverity::Error);
                return CommandOutcome::Error(err);
            };
            let db = ctx.db.clone();
            let hashing = ctx.settings.password_hashing.clone();
            let dash = dashboard.clone();
            let tx = toast_tx.clone();
            let status = format!("Resetting password for '{username}'...");
            ctx.runtime.spawn(async move {
                match admin::reset_user_password(&db, &hashing, &username, &new_password).await {
                    Ok(true) => {
                        let msg = format!("Password reset for '{username}'");
                        dash.record_command(msg.clone(), ActivitySeverity::Ok);
                        let _ = tx.send((msg, false));
                    }
                    Ok(false) => {
                        let msg = format!("User '{username}' not found");
                        dash.record_command(msg.clone(), ActivitySeverity::Warn);
                        let _ = tx.send((msg, true));
                    }
                    Err(e) => {
                        let msg = format!("Password reset failed for '{username}': {e}");
                        dash.record_command(msg.clone(), ActivitySeverity::Error);
                        let _ = tx.send((msg, true));
                    }
                }
            });
            CommandOutcome::AsyncDispatched(status)
        }
        "create-oauth-client" => {
            let (Some(name), Some(redirect_uri)) = (args.get(1).cloned(), args.get(2).cloned())
            else {
                let err = "Usage: create-oauth-client <name> <redirect_uri>".to_owned();
                dashboard.record_command(err.clone(), ActivitySeverity::Error);
                return CommandOutcome::Error(err);
            };
            let Some(ctx) = ctx else {
                let err = "Database context unavailable".to_owned();
                dashboard.record_command(err.clone(), ActivitySeverity::Error);
                return CommandOutcome::Error(err);
            };
            let db = ctx.db.clone();
            let dash = dashboard.clone();
            let tx = toast_tx.clone();
            let status = format!("Creating OAuth client '{name}'...");
            ctx.runtime.spawn(async move {
                match admin::create_oauth_client(&db, &name, &redirect_uri).await {
                    Ok(client) => {
                        dash.record_command(
                            format!(
                                "OAuth client '{name}' created · id={} · secret={}",
                                client.client_id, client.client_secret
                            ),
                            ActivitySeverity::Ok,
                        );
                        let _ = tx.send((format!("OAuth client '{name}' created"), false));
                    }
                    Err(e) => {
                        let msg = format!("Failed to create OAuth client '{name}': {e}");
                        dash.record_command(msg.clone(), ActivitySeverity::Error);
                        let _ = tx.send((msg, true));
                    }
                }
            });
            CommandOutcome::AsyncDispatched(status)
        }
        other => {
            let err = format!("Unknown command '{other}'. Type 'help' for available commands.");
            dashboard.record_command(err.clone(), ActivitySeverity::Error);
            CommandOutcome::Error(format!("Unknown command '{other}'"))
        }
    }
}
