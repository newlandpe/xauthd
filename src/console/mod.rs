mod clipboard;
mod commands;
mod state;
mod ui;

pub use commands::CommandContext;
pub use state::{ActivitySeverity, ActivitySource};

use commands::CommandOutcome;
use crossterm::event::{self, DisableMouseCapture, EnableMouseCapture, Event, KeyEventKind};
use state::{Action, ConsoleState, Snapshot, MAX_EVENTS};
use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

impl LogLevel {
    fn severity(self) -> ActivitySeverity {
        match self {
            Self::Error => ActivitySeverity::Error,
            Self::Warn => ActivitySeverity::Warn,
            Self::Info | Self::Debug | Self::Trace => ActivitySeverity::Info,
        }
    }
}

#[derive(Clone)]
pub struct Dashboard {
    inner: Arc<Mutex<DashboardData>>,
    tui_active: Arc<AtomicBool>,
}

struct DashboardData {
    started_at: Instant,
    web_address: String,
    rpc_address: String,
    db_connected: bool,
    http_total: u64,
    http_errors: u64,
    rpc_total: u64,
    rpc_errors: u64,
    connected_servers: BTreeMap<String, state::ServerStats>,
    events: VecDeque<state::Activity>,
    next_event_id: u64,
}

impl Dashboard {
    pub fn new(web_address: String, rpc_address: String) -> Self {
        Self {
            inner: Arc::new(Mutex::new(DashboardData {
                started_at: Instant::now(),
                web_address,
                rpc_address,
                db_connected: false,
                http_total: 0,
                http_errors: 0,
                rpc_total: 0,
                rpc_errors: 0,
                connected_servers: BTreeMap::new(),
                events: VecDeque::new(),
                next_event_id: 1,
            })),
            tui_active: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn set_addresses(&self, web_address: String, rpc_address: String) {
        self.with_data(|data| {
            data.web_address = web_address;
            data.rpc_address = rpc_address;
        });
    }

    pub fn set_db_connected(&self, connected: bool) {
        self.with_data(|data| {
            data.db_connected = connected;
        });
    }

    pub fn record_http(&self, method: &str, path: &str, status: u16, elapsed: Duration) {
        self.with_data(|data| {
            data.http_total += 1;
            let failed = status >= 400;
            if failed {
                data.http_errors += 1;
            }
            push_event(
                data,
                ActivitySource::Http,
                if failed {
                    ActivitySeverity::Error
                } else {
                    ActivitySeverity::Ok
                },
                None,
                format!("{method} {path} → {status} ({} ms)", elapsed.as_millis()),
            );
        });
    }

    pub fn record_rpc(&self, method: &str, succeeded: bool, elapsed: Duration) {
        self.record_rpc_from(None, method, succeeded, elapsed);
    }

    pub fn record_rpc_from(
        &self,
        server_id: Option<&str>,
        method: &str,
        succeeded: bool,
        elapsed: Duration,
    ) {
        self.with_data(|data| {
            data.rpc_total += 1;
            if !succeeded {
                data.rpc_errors += 1;
            }
            if let Some(srv) = server_id {
                if let Some(stats) = data.connected_servers.get_mut(srv) {
                    stats.rpc_total += 1;
                    if !succeeded {
                        stats.rpc_errors += 1;
                    }
                }
            }
            let status = if succeeded { "OK" } else { "ERR" };
            let message = match server_id {
                Some(srv) => format!("[{srv}] {method} {status} ({} ms)", elapsed.as_millis()),
                None => format!("{method} {status} ({} ms)", elapsed.as_millis()),
            };
            push_event(
                data,
                ActivitySource::Rpc,
                if succeeded {
                    ActivitySeverity::Ok
                } else {
                    ActivitySeverity::Error
                },
                server_id.map(str::to_owned),
                message,
            );
        });
    }

    pub fn server_connected(&self, server_id: &str) {
        self.with_data(|data| {
            data.connected_servers
                .insert(server_id.to_owned(), state::ServerStats::default());
            push_event(
                data,
                ActivitySource::Server,
                ActivitySeverity::Ok,
                Some(server_id.to_owned()),
                format!("{server_id} connected"),
            );
        });
    }

    pub fn server_disconnected(&self, server_id: &str) {
        self.with_data(|data| {
            data.connected_servers.remove(server_id);
            push_event(
                data,
                ActivitySource::Server,
                ActivitySeverity::Warn,
                Some(server_id.to_owned()),
                format!("{server_id} disconnected"),
            );
        });
    }

    pub fn record_log(&self, level: LogLevel, message: String) {
        if message.is_empty() {
            return;
        }
        self.with_data(|data| {
            push_event(data, ActivitySource::Log, level.severity(), None, message);
        });
    }

    pub fn record_command(&self, message: String, severity: ActivitySeverity) {
        self.with_data(|data| {
            push_event(data, ActivitySource::Cmd, severity, None, message);
        });
    }

    pub fn clear_events(&self) {
        self.with_data(|data| {
            data.events.clear();
        });
    }

    pub fn log_writer(&self) -> DashboardLogWriter {
        DashboardLogWriter {
            dashboard: self.clone(),
            buffer: Vec::new(),
        }
    }

    fn snapshot(&self) -> Snapshot {
        let data = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Snapshot {
            elapsed: data.started_at.elapsed(),
            web_address: data.web_address.clone(),
            rpc_address: data.rpc_address.clone(),
            db_connected: data.db_connected,
            http_total: data.http_total,
            http_errors: data.http_errors,
            rpc_total: data.rpc_total,
            rpc_errors: data.rpc_errors,
            connected_servers: data.connected_servers.keys().cloned().collect(),
            server_stats: data.connected_servers.clone(),
            events: data.events.iter().cloned().collect(),
            total_events_seen: data.next_event_id.saturating_sub(1),
        }
    }

    fn with_data(&self, update: impl FnOnce(&mut DashboardData)) {
        let mut data = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        update(&mut data);
    }
}

fn push_event(
    data: &mut DashboardData,
    source: ActivitySource,
    severity: ActivitySeverity,
    server_id: Option<String>,
    message: String,
) {
    if data.events.len() == MAX_EVENTS {
        data.events.pop_front();
    }
    let id = data.next_event_id;
    data.next_event_id += 1;
    data.events.push_back(state::Activity {
        id,
        elapsed: data.started_at.elapsed(),
        source,
        severity,
        server_id,
        message,
    });
}

#[derive(Clone)]
pub struct DashboardLogWriter {
    dashboard: Dashboard,
    buffer: Vec<u8>,
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for DashboardLogWriter {
    type Writer = Self;

    fn make_writer(&'a self) -> Self::Writer {
        Self {
            dashboard: self.dashboard.clone(),
            buffer: Vec::new(),
        }
    }
}

impl Write for DashboardLogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.buffer.extend_from_slice(buf);
        while let Some(pos) = self.buffer.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = self.buffer.drain(..=pos).collect();
            let text = String::from_utf8_lossy(&line);
            let cleaned = strip_ansi(text.trim_end_matches(['\r', '\n']));
            let (level, body) = parse_log_line(&cleaned);
            self.dashboard.record_log(level, body.to_owned());
            if !self.dashboard.tui_active.load(Ordering::Relaxed) {
                let mut stderr = io::stderr().lock();
                let _ = stderr.write_all(&line);
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if !self.buffer.is_empty() {
            let raw = std::mem::take(&mut self.buffer);
            let text = String::from_utf8_lossy(&raw);
            let cleaned = strip_ansi(text.trim_end_matches(['\r', '\n']));
            let (level, body) = parse_log_line(&cleaned);
            self.dashboard.record_log(level, body.to_owned());
            if !self.dashboard.tui_active.load(Ordering::Relaxed) {
                let mut stderr = io::stderr().lock();
                let _ = stderr.write_all(&raw);
            }
        }
        Ok(())
    }
}

fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            let _ = chars.next();
            for next in chars.by_ref() {
                if ('@'..='~').contains(&next) {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn parse_log_line(line: &str) -> (LogLevel, &str) {
    let trimmed = line.trim_start();
    for (prefix, level) in [
        ("ERROR ", LogLevel::Error),
        ("WARN ", LogLevel::Warn),
        ("INFO ", LogLevel::Info),
        ("DEBUG ", LogLevel::Debug),
        ("TRACE ", LogLevel::Trace),
    ] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            return (level, rest.trim_start());
        }
    }
    (LogLevel::Info, trimmed)
}

pub fn run(
    dashboard: Dashboard,
    stop: Arc<AtomicBool>,
    commands: Option<CommandContext>,
) -> io::Result<()> {
    ratatui::run(|terminal| {
        let _guard = TerminalGuard::enter(&dashboard);
        let mut state = ConsoleState::default();
        let (toast_tx, toast_rx) = mpsc::channel::<(String, bool)>();
        let mut last_areas = state::UiAreas::default();

        loop {
            if stop.load(Ordering::Relaxed) {
                return Ok(());
            }

            while let Ok((message, failed)) = toast_rx.try_recv() {
                state.set_toast(message, failed);
            }

            let live = dashboard.snapshot();
            terminal.draw(|frame| {
                last_areas = ui::render(frame, &live, &mut state);
            })?;

            if event::poll(Duration::from_millis(100))? {
                let effective = state.effective_snapshot(&live).clone();
                let action = match event::read()? {
                    Event::Key(key)
                        if matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) =>
                    {
                        state.handle_key(key, &effective)
                    }
                    Event::Mouse(mouse) if state.mouse_capture => {
                        state.handle_mouse(mouse, last_areas, &effective)
                    }
                    _ => Action::None,
                };

                match action {
                    Action::None => {}
                    Action::Quit => return Ok(()),
                    Action::Copy(text, count) => {
                        if let Err(err) = clipboard::copy_to_clipboard(&text) {
                            state.set_toast(format!("Copy failed: {err}"), true);
                        } else if count == 1 {
                            state.set_toast("Copied 1 row".to_owned(), false);
                        } else {
                            state.set_toast(format!("Copied {count} rows"), false);
                        }
                    }
                    Action::ClearEvents => {
                        dashboard.clear_events();
                        state.set_toast("Activity cleared".to_owned(), false);
                    }
                    Action::ToggleMouse(enabled) => {
                        if enabled {
                            crossterm::execute!(io::stdout(), EnableMouseCapture)?;
                            state.set_toast("TUI mouse capture enabled".to_owned(), false);
                        } else {
                            crossterm::execute!(io::stdout(), DisableMouseCapture)?;
                            state.set_toast(
                                "TUI mouse capture disabled (native selection)".to_owned(),
                                false,
                            );
                        }
                    }
                    Action::ExecuteCommand(raw) => {
                        match commands::dispatch(
                            &raw,
                            &dashboard,
                            &live,
                            commands.as_ref(),
                            &toast_tx,
                        ) {
                            CommandOutcome::Handled(msg) => {
                                if !msg.is_empty() {
                                    state.set_toast(msg, false);
                                }
                            }
                            CommandOutcome::AsyncDispatched(msg) => {
                                state.set_toast(msg, false);
                            }
                            CommandOutcome::Clear => {
                                dashboard.clear_events();
                                state.clear_selection();
                                state.paused = false;
                                state.paused_snapshot = None;
                                state.set_toast("Activity cleared".to_owned(), false);
                            }
                            CommandOutcome::Stop => return Ok(()),
                            CommandOutcome::Error(err) => {
                                state.set_toast(err, true);
                            }
                        }
                    }
                }
            }
        }
    })
}

struct TerminalGuard {
    tui_active: Arc<AtomicBool>,
}

impl TerminalGuard {
    fn enter(dashboard: &Dashboard) -> Self {
        dashboard.tui_active.store(true, Ordering::Relaxed);
        Self {
            tui_active: dashboard.tui_active.clone(),
        }
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        self.tui_active.store(false, Ordering::Relaxed);
        let _ = crossterm::execute!(io::stdout(), DisableMouseCapture);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;
    use state::{InputMode, Overlay};

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    #[test]
    fn parses_quotes_and_redacts_password() {
        assert_eq!(
            commands::parse_args(r#"create-oauth-client "My App" 'https://example.com/cb'"#),
            vec!["create-oauth-client", "My App", "https://example.com/cb"]
        );
        assert_eq!(
            commands::redact_command("reset-password Steve SuperSecret123"),
            "reset-password Steve ***"
        );
    }

    #[test]
    fn completes_unique_and_common_prefix_commands() {
        assert_eq!(commands::complete_command("unb"), Some("unban".to_owned()));
        assert_eq!(
            commands::complete_command("reset"),
            Some("reset-password".to_owned())
        );
        assert_eq!(commands::complete_command("s"), None);
    }

    #[test]
    fn selection_tracks_event_id_when_new_events_arrive() {
        let dash = Dashboard::new("127.0.0.1:8080".into(), "127.0.0.1:50051".into());
        dash.record_http("GET", "/a", 200, Duration::from_millis(5));
        dash.record_http("GET", "/b", 200, Duration::from_millis(6));

        let mut state = ConsoleState::default();
        let snap1 = dash.snapshot();
        state.handle_key(key(KeyCode::Down), &snap1);
        let selected_id = state.activity_cursor_id;
        assert!(selected_id.is_some());

        dash.record_http("GET", "/c", 200, Duration::from_millis(7));
        let snap2 = dash.snapshot();
        let visible2 = state.visible_events(&snap2);
        let selected = state.selected_activity_event(&visible2).unwrap();
        assert!(selected.message.contains("/b"));
    }

    #[test]
    fn esc_unwinds_state_without_quitting() {
        let dash = Dashboard::new("127.0.0.1:8080".into(), "127.0.0.1:50051".into());
        dash.record_http("GET", "/a", 200, Duration::from_millis(2));
        let snap = dash.snapshot();
        let mut state = ConsoleState::default();

        state.handle_key(key(KeyCode::Char('2')), &snap);
        state.handle_key(key(KeyCode::Char('/')), &snap);
        state.handle_key(key(KeyCode::Char('a')), &snap);
        state.handle_key(key(KeyCode::Enter), &snap);
        state.handle_key(key(KeyCode::Down), &snap);

        assert_eq!(state.handle_key(key(KeyCode::Esc), &snap), Action::None);
        assert!(state.activity_cursor_id.is_none());
        assert_eq!(state.handle_key(key(KeyCode::Esc), &snap), Action::None);
        assert!(state.search_query.is_empty());
        assert_eq!(state.handle_key(key(KeyCode::Esc), &snap), Action::None);
        assert_eq!(state.filter, state::ActivityFilter::All);
        assert_eq!(state.handle_key(key(KeyCode::Esc), &snap), Action::None);
    }

    #[test]
    fn command_mode_supports_utf8_editing_and_redacted_history() {
        let dash = Dashboard::new("127.0.0.1:8080".into(), "127.0.0.1:50051".into());
        let snap = dash.snapshot();
        let mut state = ConsoleState::default();

        state.handle_key(key(KeyCode::Char(':')), &snap);
        assert_eq!(state.mode, InputMode::Command);
        for ch in "reset-password Іван секрет".chars() {
            state.handle_key(key(KeyCode::Char(ch)), &snap);
        }
        state.handle_key(key(KeyCode::Left), &snap);
        state.handle_key(key(KeyCode::Backspace), &snap);
        assert_eq!(state.command_input, "reset-password Іван секрт");

        let action = state.handle_key(key(KeyCode::Enter), &snap);
        assert_eq!(
            action,
            Action::ExecuteCommand("reset-password Іван секрт".to_owned())
        );
        assert_eq!(
            state.command_history,
            vec!["reset-password Іван ***".to_owned()]
        );
    }

    #[test]
    fn renders_cleanly_at_wide_narrow_and_tiny_sizes() {
        let dash = Dashboard::new("0.0.0.0:8080".into(), "127.0.0.1:50051".into());
        dash.set_db_connected(true);
        dash.server_connected("survival-1");
        dash.record_http("GET", "/authorize", 200, Duration::from_millis(4));
        dash.record_rpc("verify_password", false, Duration::from_millis(12));
        dash.record_log(LogLevel::Warn, "Rate limit triggered".into());
        let snap = dash.snapshot();

        for (w, h, must_contain) in [
            (100, 28, "xauthd"),
            (72, 24, "Activity"),
            (30, 8, "Terminal too small"),
        ] {
            let mut state = ConsoleState::default();
            if w == 100 {
                state.overlay = Overlay::Help;
            }
            let backend = TestBackend::new(w, h);
            let mut terminal = Terminal::new(backend).unwrap();
            terminal
                .draw(|frame| {
                    let _ = ui::render(frame, &snap, &mut state);
                })
                .unwrap();
            let text: String = terminal
                .backend()
                .buffer()
                .content()
                .iter()
                .map(|c| c.symbol())
                .collect();
            assert!(
                text.contains(must_contain),
                "Expected buffer ({w}x{h}) to contain {must_contain:?}"
            );
        }
    }

    #[test]
    fn strips_ansi_and_parses_log_level() {
        let cleaned = strip_ansi("\x1b[33mWARN\x1b[0m xauth_core: Rate limit");
        let (lvl, msg) = parse_log_line(&cleaned);
        assert_eq!(lvl, LogLevel::Warn);
        assert_eq!(msg, "xauth_core: Rate limit");
    }

    #[test]
    fn activity_and_filter_colors_are_theme_agnostic() {
        use ratatui::style::{Color, Modifier};

        let dash = Dashboard::new("0.0.0.0:8080".into(), "127.0.0.1:50051".into());
        dash.record_log(LogLevel::Info, "xauth_core: Migrations applied".into());
        dash.record_log(LogLevel::Info, "xauth_core: Server ready".into());
        let snap = dash.snapshot();

        let mut state = ConsoleState::default();
        // Select the top row ("Server ready"), leaving the second row ("Migrations applied") unselected.
        state.handle_key(key(KeyCode::Down), &snap);

        let backend = TestBackend::new(90, 24);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut areas = state::UiAreas::default();
        terminal
            .draw(|frame| {
                areas = ui::render(frame, &snap, &mut state);
            })
            .unwrap();

        let buf = terminal.backend().buffer();

        // Active filter pill uses Cyan + REVERSED (never hardcoded Black).
        let (_, all_pill) = areas.filter_pills[0];
        for x in all_pill.x..(all_pill.x + all_pill.width) {
            let cell = &buf[(x, all_pill.y)];
            assert_eq!(cell.fg, Color::Cyan);
            assert!(cell.modifier.contains(Modifier::REVERSED));
        }

        // Selected row uses uniform REVERSED styling with no hardcoded indexed/DarkGray bg.
        let selected_y = areas.activity.y + 1;
        let first_fg = buf[(areas.activity.x + 1, selected_y)].fg;
        let first_bg = buf[(areas.activity.x + 1, selected_y)].bg;
        for x in (areas.activity.x + 1)..(areas.activity.x + areas.activity.width - 1) {
            let cell = &buf[(x, selected_y)];
            assert!(cell.modifier.contains(Modifier::REVERSED));
            assert_eq!(cell.fg, first_fg);
            assert_eq!(cell.bg, first_bg);
            assert_ne!(cell.bg, Color::DarkGray);
            assert!(!matches!(cell.bg, Color::Indexed(_)));
        }

        // Unselected Log/Info row uses DarkGray for timestamp/badge/target and Reset for message body.
        let unselected_y = areas.activity.y + 2;
        let line_cells: Vec<_> = ((areas.activity.x + 1)
            ..(areas.activity.x + areas.activity.width - 1))
            .map(|x| &buf[(x, unselected_y)])
            .collect();
        let line_text: String = line_cells.iter().map(|c| c.symbol()).collect();
        let time_pos = line_text.find("00:00:").unwrap();
        let badge_pos = line_text.find("LOG").unwrap();
        let target_pos = line_text.find("xauth_core:").unwrap();
        let body_pos = line_text.find("Migrations").unwrap();

        assert_eq!(line_cells[time_pos].fg, Color::DarkGray);
        assert_eq!(line_cells[badge_pos].fg, Color::DarkGray);
        assert_eq!(line_cells[target_pos].fg, Color::DarkGray);
        assert_eq!(line_cells[body_pos].fg, Color::Reset);
        for cell in line_cells {
            assert_ne!(cell.fg, Color::Gray);
            assert_ne!(cell.fg, Color::White);
        }
    }

    #[test]
    fn enter_on_server_filters_activity_and_esc_clears_it() {
        let dash = Dashboard::new("0.0.0.0:8080".into(), "127.0.0.1:50051".into());
        dash.server_connected("lobby-1");
        dash.server_connected("survival-1");
        dash.record_rpc_from(Some("lobby-1"), "Login", true, Duration::from_millis(5));
        dash.record_rpc_from(Some("lobby-1"), "Login", false, Duration::from_millis(8));
        dash.record_rpc_from(
            Some("survival-1"),
            "Session",
            true,
            Duration::from_millis(3),
        );
        let snap = dash.snapshot();

        let lobby_stats = snap.server_stats.get("lobby-1").copied().unwrap();
        assert_eq!(lobby_stats.rpc_total, 2);
        assert_eq!(lobby_stats.rpc_errors, 1);
        let survival_stats = snap.server_stats.get("survival-1").copied().unwrap();
        assert_eq!(survival_stats.rpc_total, 1);
        assert_eq!(survival_stats.rpc_errors, 0);

        let mut state = ConsoleState::default();
        state.handle_key(key(KeyCode::Tab), &snap);
        assert_eq!(state.server_cursor.as_deref(), Some("lobby-1"));
        state.handle_key(key(KeyCode::Enter), &snap);

        assert_eq!(state.server_filter.as_deref(), Some("lobby-1"));
        assert_eq!(state.pane, state::ActivePane::Activity);

        let visible = state.visible_events(&snap);
        assert_eq!(visible.len(), 3);
        assert!(visible
            .iter()
            .all(|e| e.server_id.as_deref() == Some("lobby-1")));

        state.handle_key(key(KeyCode::Esc), &snap);
        assert!(state.server_filter.is_none());
    }

    #[test]
    fn active_pane_focus_uses_accent_border_and_dimmed_inactive_borders() {
        use ratatui::style::{Color, Modifier};

        let dash = Dashboard::new("0.0.0.0:8080".into(), "127.0.0.1:50051".into());
        dash.server_connected("lobby-1");
        let snap = dash.snapshot();

        let backend = TestBackend::new(100, 28);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut state = ConsoleState::default();
        let mut areas = state::UiAreas::default();

        let title_row = |buf: &ratatui::buffer::Buffer, rect: ratatui::layout::Rect| -> String {
            (rect.x..rect.x + rect.width)
                .map(|x| buf[(x, rect.y)].symbol())
                .collect()
        };

        // Initially Activity is focused.
        terminal
            .draw(|frame| {
                areas = ui::render(frame, &snap, &mut state);
            })
            .unwrap();
        let buf = terminal.backend().buffer();
        let act_corner = &buf[(areas.activity.x, areas.activity.y)];
        let srv_corner = &buf[(areas.servers.x, areas.servers.y)];
        let cmd_corner = &buf[(areas.command.x, areas.command.y)];
        assert_eq!(act_corner.symbol(), "╭");
        assert_eq!(srv_corner.symbol(), "╭");
        assert_eq!(cmd_corner.symbol(), "╭");
        assert_eq!(act_corner.fg, Color::Blue);
        assert!(!act_corner.modifier.contains(Modifier::DIM));
        assert!(title_row(buf, areas.activity).contains("▸"));
        assert_eq!(srv_corner.fg, Color::DarkGray);
        assert!(srv_corner.modifier.contains(Modifier::DIM));

        // Tab focuses Servers.
        state.handle_key(key(KeyCode::Tab), &snap);
        terminal
            .draw(|frame| {
                areas = ui::render(frame, &snap, &mut state);
            })
            .unwrap();
        let buf = terminal.backend().buffer();
        let act_corner = &buf[(areas.activity.x, areas.activity.y)];
        let srv_corner = &buf[(areas.servers.x, areas.servers.y)];
        assert_eq!(srv_corner.symbol(), "╭");
        assert_eq!(srv_corner.fg, Color::Blue);
        assert!(!srv_corner.modifier.contains(Modifier::DIM));
        assert!(title_row(buf, areas.servers).contains("▸"));
        assert_eq!(act_corner.fg, Color::DarkGray);
        assert!(act_corner.modifier.contains(Modifier::DIM));

        // ':' focuses Command.
        state.handle_key(key(KeyCode::Char(':')), &snap);
        terminal
            .draw(|frame| {
                areas = ui::render(frame, &snap, &mut state);
            })
            .unwrap();
        let buf = terminal.backend().buffer();
        let act_corner = &buf[(areas.activity.x, areas.activity.y)];
        let srv_corner = &buf[(areas.servers.x, areas.servers.y)];
        let cmd_corner = &buf[(areas.command.x, areas.command.y)];
        assert_eq!(cmd_corner.symbol(), "╭");
        assert_eq!(cmd_corner.fg, Color::Yellow);
        assert!(!cmd_corner.modifier.contains(Modifier::DIM));
        assert!(title_row(buf, areas.command).contains("▸"));
        assert_eq!(act_corner.fg, Color::DarkGray);
        assert!(act_corner.modifier.contains(Modifier::DIM));
        assert_eq!(srv_corner.fg, Color::DarkGray);
        assert!(srv_corner.modifier.contains(Modifier::DIM));
    }
}
