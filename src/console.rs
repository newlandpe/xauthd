use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use crossterm::event::{
    self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEventKind, KeyModifiers,
    MouseButton, MouseEventKind,
};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph, Wrap};
use ratatui::Frame;
use std::collections::{BTreeSet, VecDeque};
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_EVENTS: usize = 24;

#[derive(Clone)]
pub struct Dashboard {
    inner: Arc<Mutex<DashboardData>>,
}

struct DashboardData {
    started_at: Instant,
    web_address: String,
    rpc_address: String,
    http_total: u64,
    http_errors: u64,
    rpc_total: u64,
    rpc_errors: u64,
    connected_servers: BTreeSet<String>,
    events: VecDeque<Activity>,
}

#[derive(Clone)]
struct Activity {
    elapsed: Duration,
    source: String,
    message: String,
    failed: bool,
}

struct Snapshot {
    elapsed: Duration,
    web_address: String,
    rpc_address: String,
    http_total: u64,
    http_errors: u64,
    rpc_total: u64,
    rpc_errors: u64,
    connected_servers: Vec<String>,
    events: Vec<Activity>,
}

impl Dashboard {
    pub fn new(web_address: String, rpc_address: String) -> Self {
        Self {
            inner: Arc::new(Mutex::new(DashboardData {
                started_at: Instant::now(),
                web_address,
                rpc_address,
                http_total: 0,
                http_errors: 0,
                rpc_total: 0,
                rpc_errors: 0,
                connected_servers: BTreeSet::new(),
                events: VecDeque::new(),
            })),
        }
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
                "HTTP",
                format!("{method} {path} → {status} ({} ms)", elapsed.as_millis()),
                failed,
            );
        });
    }

    pub fn record_rpc(&self, method: &str, succeeded: bool, elapsed: Duration) {
        self.with_data(|data| {
            data.rpc_total += 1;
            if !succeeded {
                data.rpc_errors += 1;
            }
            push_event(
                data,
                "RPC",
                format!(
                    "{method} {} ({} ms)",
                    if succeeded { "OK" } else { "ERR" },
                    elapsed.as_millis()
                ),
                !succeeded,
            );
        });
    }

    pub fn server_connected(&self, server_id: &str) {
        self.with_data(|data| {
            data.connected_servers.insert(server_id.to_owned());
            push_event(data, "SERVER", format!("{server_id} connected"), false);
        });
    }

    pub fn server_disconnected(&self, server_id: &str) {
        self.with_data(|data| {
            data.connected_servers.remove(server_id);
            push_event(data, "SERVER", format!("{server_id} disconnected"), true);
        });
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
            http_total: data.http_total,
            http_errors: data.http_errors,
            rpc_total: data.rpc_total,
            rpc_errors: data.rpc_errors,
            connected_servers: data.connected_servers.iter().cloned().collect(),
            events: data.events.iter().cloned().collect(),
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

fn push_event(data: &mut DashboardData, source: &str, message: String, failed: bool) {
    if data.events.len() == MAX_EVENTS {
        data.events.pop_front();
    }
    data.events.push_back(Activity {
        elapsed: data.started_at.elapsed(),
        source: source.to_owned(),
        message,
        failed,
    });
}

pub fn run(dashboard: Dashboard, stop: Arc<AtomicBool>) -> io::Result<()> {
    ratatui::run(|terminal| {
        crossterm::execute!(io::stdout(), EnableMouseCapture)?;
        let _mouse_capture = MouseCaptureGuard;
        let mut selection = Selection::default();

        loop {
            if stop.load(Ordering::Relaxed) {
                return Ok(());
            }

            let snapshot = dashboard.snapshot();
            let areas = DashboardAreas::new(terminal.size()?.into());
            terminal.draw(|frame| render(frame, &snapshot, &selection))?;

            if event::poll(Duration::from_millis(100))? {
                match event::read()? {
                    Event::Key(key) if key.kind == KeyEventKind::Press => {
                        if key.code == KeyCode::Esc || key.code == KeyCode::Char('q') {
                            return Ok(());
                        }
                        if key.code == KeyCode::Char('c')
                            && key.modifiers.contains(KeyModifiers::CONTROL)
                        {
                            if let Some(lines) = selected_lines(&snapshot, &selection) {
                                copy_line_to_clipboard(&lines)?;
                                selection.copied = true;
                            } else {
                                selection.copied = false;
                            }
                        }
                    }
                    Event::Mouse(mouse)
                        if mouse.kind == MouseEventKind::Down(MouseButton::Left) =>
                    {
                        handle_click(
                            areas,
                            &snapshot,
                            mouse.column,
                            mouse.row,
                            mouse.modifiers,
                            &mut selection,
                        )?;
                    }
                    _ => {}
                }
            }
        }
    })
}

struct MouseCaptureGuard;

impl Drop for MouseCaptureGuard {
    fn drop(&mut self) {
        let _ = crossterm::execute!(io::stdout(), DisableMouseCapture);
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum ActivityFilter {
    #[default]
    All,
    Http,
    Rpc,
    Server,
}

impl ActivityFilter {
    fn includes(self, event: &Activity) -> bool {
        match self {
            Self::All => true,
            Self::Http => event.source == "HTTP",
            Self::Rpc => event.source == "RPC",
            Self::Server => event.source == "SERVER",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::All => "all activity",
            Self::Http => "HTTP",
            Self::Rpc => "RPC",
            Self::Server => "server events",
        }
    }
}

#[derive(Default)]
struct Selection {
    filter: ActivityFilter,
    activity_anchor: Option<usize>,
    activity_range: Option<(usize, usize)>,
    server_anchor: Option<usize>,
    server_range: Option<(usize, usize)>,
    copied: bool,
}

#[derive(Clone, Copy)]
struct DashboardAreas {
    title: Rect,
    summary: Rect,
    services: Rect,
    activity: Rect,
    backends: Rect,
    recent_activity: Rect,
    connected_servers: Rect,
    footer: Rect,
}

impl DashboardAreas {
    fn new(area: Rect) -> Self {
        let rows = Layout::vertical([
            Constraint::Length(3),
            Constraint::Length(7),
            Constraint::Min(5),
            Constraint::Length(1),
        ])
        .split(area);
        let panels = Layout::horizontal([
            Constraint::Percentage(40),
            Constraint::Percentage(35),
            Constraint::Percentage(25),
        ])
        .split(rows[1]);
        let lower = Layout::horizontal([Constraint::Percentage(72), Constraint::Percentage(28)])
            .split(rows[2]);

        Self {
            title: rows[0],
            summary: rows[1],
            services: panels[0],
            activity: panels[1],
            backends: panels[2],
            recent_activity: lower[0],
            connected_servers: lower[1],
            footer: rows[3],
        }
    }
}

fn handle_click(
    areas: DashboardAreas,
    snapshot: &Snapshot,
    x: u16,
    y: u16,
    modifiers: KeyModifiers,
    selection: &mut Selection,
) -> io::Result<()> {
    selection.copied = false;

    if contains(areas.services, x, y) {
        clear_row_selection(selection);
        selection.filter = ActivityFilter::All;
    } else if contains(areas.activity, x, y) {
        clear_row_selection(selection);
        let first_line = areas.activity.y.saturating_add(1);
        selection.filter = match y.saturating_sub(first_line) {
            0 => ActivityFilter::Http,
            1 => ActivityFilter::Rpc,
            _ => ActivityFilter::All,
        };
    } else if contains(areas.backends, x, y) {
        clear_row_selection(selection);
        selection.filter = ActivityFilter::Server;
    } else if contains(areas.recent_activity, x, y) {
        let row = y.saturating_sub(areas.recent_activity.y.saturating_add(1)) as usize;
        let event_count = snapshot
            .events
            .iter()
            .filter(|event| selection.filter.includes(event))
            .count();
        if y > areas.recent_activity.y && row < event_count {
            let anchor = if modifiers.contains(KeyModifiers::SHIFT) {
                selection.activity_anchor.unwrap_or(row)
            } else {
                row
            };
            selection.activity_anchor = Some(anchor);
            selection.activity_range = Some((anchor.min(row), anchor.max(row)));
            selection.server_anchor = None;
            selection.server_range = None;
        }
    } else if contains(areas.connected_servers, x, y) {
        let row = y.saturating_sub(areas.connected_servers.y.saturating_add(1)) as usize;
        if y > areas.connected_servers.y && row < snapshot.connected_servers.len() {
            let anchor = if modifiers.contains(KeyModifiers::SHIFT) {
                selection.server_anchor.unwrap_or(row)
            } else {
                row
            };
            selection.server_anchor = Some(anchor);
            selection.server_range = Some((anchor.min(row), anchor.max(row)));
            selection.activity_anchor = None;
            selection.activity_range = None;
        }
    }

    if let Some(lines) = selected_lines(snapshot, selection) {
        copy_line_to_clipboard(&lines)?;
        selection.copied = true;
    }
    Ok(())
}

fn clear_row_selection(selection: &mut Selection) {
    selection.activity_anchor = None;
    selection.activity_range = None;
    selection.server_anchor = None;
    selection.server_range = None;
}

fn selected_lines(snapshot: &Snapshot, selection: &Selection) -> Option<String> {
    if let Some((start, end)) = selection.activity_range {
        let events: Vec<&Activity> = snapshot
            .events
            .iter()
            .filter(|event| selection.filter.includes(event))
            .rev()
            .collect();
        return (end < events.len()).then(|| {
            events[start..=end]
                .iter()
                .map(|event| activity_line(event))
                .collect::<Vec<_>>()
                .join("\n")
        });
    }

    if let Some((start, end)) = selection.server_range {
        return (end < snapshot.connected_servers.len()).then(|| {
            snapshot.connected_servers[start..=end]
                .iter()
                .map(|server| format!("● {server}"))
                .collect::<Vec<_>>()
                .join("\n")
        });
    }

    None
}

fn activity_line(event: &Activity) -> String {
    format!(
        "+{:>5.1}s {:<6} {}",
        event.elapsed.as_secs_f64(),
        event.source,
        event.message
    )
}

fn copy_line_to_clipboard(line: &str) -> io::Result<()> {
    if std::env::var_os("WAYLAND_DISPLAY").is_some()
        && copy_with_command("wl-copy", &[], line, true).is_ok()
    {
        return Ok(());
    }
    if std::env::var_os("DISPLAY").is_some()
        && copy_with_command("xclip", &["-selection", "clipboard", "-in"], line, false).is_ok()
    {
        return Ok(());
    }

    let encoded = BASE64_STANDARD.encode(line.as_bytes());
    let mut stdout = io::stdout().lock();
    write!(stdout, "\x1b]52;c;{encoded}\x07")?;
    stdout.flush()
}

fn copy_with_command(
    program: &str,
    args: &[&str],
    line: &str,
    wait_for_exit: bool,
) -> io::Result<()> {
    let mut child = std::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()?;
    let mut stdin = child.stdin.take().ok_or_else(|| {
        io::Error::new(io::ErrorKind::BrokenPipe, "clipboard process has no stdin")
    })?;
    stdin.write_all(line.as_bytes())?;
    drop(stdin);

    if wait_for_exit {
        let status = child.wait()?;
        if !status.success() {
            return Err(io::Error::other("clipboard command failed"));
        }
    } else {
        std::thread::sleep(Duration::from_millis(30));
        if let Some(status) = child.try_wait()? {
            if !status.success() {
                return Err(io::Error::other("clipboard command failed"));
            }
        }
    }
    Ok(())
}

fn contains(area: Rect, x: u16, y: u16) -> bool {
    x >= area.x
        && x < area.x.saturating_add(area.width)
        && y >= area.y
        && y < area.y.saturating_add(area.height)
}

fn render(frame: &mut Frame<'_>, snapshot: &Snapshot, selection: &Selection) {
    let areas = DashboardAreas::new(frame.area());

    let title = Paragraph::new(Line::from(vec![
        Span::styled(
            "xauthd",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("  Authentication Core"),
        Span::styled(
            "                                      RUNNING",
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        ),
    ]))
    .block(Block::default().borders(Borders::ALL));
    frame.render_widget(title, areas.title);

    let panels = Layout::horizontal([
        Constraint::Percentage(40),
        Constraint::Percentage(35),
        Constraint::Percentage(25),
    ])
    .split(areas.summary);

    let status = Paragraph::new(vec![
        Line::from(format!(
            "Uptime       {}",
            format_duration(snapshot.elapsed)
        )),
        Line::from(format!("Web          {}", snapshot.web_address)),
        Line::from(format!("NDJSON-RPC   {}", snapshot.rpc_address)),
    ])
    .block(Block::default().borders(Borders::ALL).title(" Services "))
    .wrap(Wrap { trim: true });
    frame.render_widget(status, panels[0]);

    let traffic = Paragraph::new(vec![
        Line::from(format!(
            "HTTP   {:>8} requests   {:>5} errors",
            snapshot.http_total, snapshot.http_errors
        )),
        Line::from(format!(
            "RPC    {:>8} requests   {:>5} errors",
            snapshot.rpc_total, snapshot.rpc_errors
        )),
        Line::from("Database connected"),
    ])
    .block(Block::default().borders(Borders::ALL).title(" Activity "))
    .wrap(Wrap { trim: true });
    frame.render_widget(traffic, panels[1]);

    let servers = Paragraph::new(vec![
        Line::from(format!("Connected: {}", snapshot.connected_servers.len())),
        Line::from("Live server links"),
    ])
    .block(Block::default().borders(Borders::ALL).title(" Backends "))
    .wrap(Wrap { trim: true });
    frame.render_widget(servers, panels[2]);

    let events: Vec<ListItem> = snapshot
        .events
        .iter()
        .filter(|event| selection.filter.includes(event))
        .rev()
        .enumerate()
        .map(|(index, event)| {
            let color = if event.failed {
                Color::Red
            } else {
                Color::Green
            };
            let item = ListItem::new(Line::from(vec![
                Span::styled(
                    format!("+{:>5.1}s ", event.elapsed.as_secs_f64()),
                    Style::default().fg(Color::DarkGray),
                ),
                Span::styled(
                    format!("{:<6} ", event.source),
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(event.message.clone(), Style::default().fg(color)),
            ]));
            if selection
                .activity_range
                .is_some_and(|(start, end)| (start..=end).contains(&index))
            {
                item.style(Style::default().add_modifier(Modifier::REVERSED))
            } else {
                item
            }
        })
        .collect();
    frame.render_widget(
        List::new(events).block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Recent activity "),
        ),
        areas.recent_activity,
    );

    let server_items: Vec<ListItem> = snapshot
        .connected_servers
        .iter()
        .enumerate()
        .map(|(index, server)| {
            let item = ListItem::new(Line::from(vec![
                Span::styled("● ", Style::default().fg(Color::Green)),
                Span::raw(server.clone()),
            ]));
            if selection
                .server_range
                .is_some_and(|(start, end)| (start..=end).contains(&index))
            {
                item.style(Style::default().add_modifier(Modifier::REVERSED))
            } else {
                item
            }
        })
        .collect();
    frame.render_widget(
        List::new(server_items).block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Connected servers "),
        ),
        areas.connected_servers,
    );

    let selected_count = if let Some((start, end)) = selection.activity_range {
        Some(end - start + 1)
    } else if let Some((start, end)) = selection.server_range {
        Some(end - start + 1)
    } else {
        None
    };
    let selected_text = if let Some((start, end)) = selection.activity_range {
        if start != end {
            format!(" · {} rows selected", end - start + 1)
        } else {
            snapshot
                .events
                .iter()
                .filter(|event| selection.filter.includes(event))
                .rev()
                .nth(start)
                .map(|event| format!(" · {}", event.message))
                .unwrap_or_default()
        }
    } else if let Some((start, end)) = selection.server_range {
        if start != end {
            format!(" · {} servers selected", end - start + 1)
        } else {
            snapshot
                .connected_servers
                .get(start)
                .map(|server| format!(" · {server}"))
                .unwrap_or_default()
        }
    } else {
        String::new()
    };
    frame.render_widget(
        Paragraph::new(format!(
            " {}{}{} · Shift+click range · Ctrl+C copy · q / Esc quit ",
            selection.filter.label(),
            selected_text,
            if selection.copied {
                " · copied"
            } else if selected_count.is_some() {
                " · selected"
            } else {
                ""
            }
        ))
        .style(Style::default().fg(Color::DarkGray)),
        areas.footer,
    );
}

fn format_duration(duration: Duration) -> String {
    let seconds = duration.as_secs();
    format!(
        "{:02}:{:02}:{:02}",
        seconds / 3600,
        (seconds / 60) % 60,
        seconds % 60
    )
}
