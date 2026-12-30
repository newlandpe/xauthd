use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph, Wrap};
use ratatui::Frame;
use std::collections::{BTreeSet, VecDeque};
use std::io;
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
    ratatui::run(|terminal| loop {
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }

        let snapshot = dashboard.snapshot();
        terminal.draw(|frame| render(frame, &snapshot))?;

        if event::poll(Duration::from_millis(100))? {
            if let Event::Key(key) = event::read()? {
                let quit = key.kind == KeyEventKind::Press
                    && (key.code == KeyCode::Esc
                        || key.code == KeyCode::Char('q')
                        || (key.code == KeyCode::Char('c')
                            && key.modifiers.contains(KeyModifiers::CONTROL)));
                if quit {
                    return Ok(());
                }
            }
        }
    })
}

fn render(frame: &mut Frame<'_>, snapshot: &Snapshot) {
    let areas = Layout::vertical([
        Constraint::Length(3),
        Constraint::Length(7),
        Constraint::Min(5),
        Constraint::Length(1),
    ])
    .split(frame.area());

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
    frame.render_widget(title, areas[0]);

    let panels = Layout::horizontal([
        Constraint::Percentage(40),
        Constraint::Percentage(35),
        Constraint::Percentage(25),
    ])
    .split(areas[1]);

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

    let lower = Layout::horizontal([Constraint::Percentage(72), Constraint::Percentage(28)])
        .split(areas[2]);
    let events: Vec<ListItem> = snapshot
        .events
        .iter()
        .rev()
        .map(|event| {
            let color = if event.failed {
                Color::Red
            } else {
                Color::Green
            };
            ListItem::new(Line::from(vec![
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
            ]))
        })
        .collect();
    frame.render_widget(
        List::new(events).block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Recent activity "),
        ),
        lower[0],
    );

    let server_items: Vec<ListItem> = snapshot
        .connected_servers
        .iter()
        .map(|server| {
            ListItem::new(Line::from(vec![
                Span::styled("● ", Style::default().fg(Color::Green)),
                Span::raw(server.clone()),
            ]))
        })
        .collect();
    frame.render_widget(
        List::new(server_items).block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Connected servers "),
        ),
        lower[1],
    );

    frame.render_widget(
        Paragraph::new(" q / Esc / Ctrl-C: quit ").style(Style::default().fg(Color::DarkGray)),
        areas[3],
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
