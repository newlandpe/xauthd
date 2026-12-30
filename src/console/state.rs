use crate::console::commands;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::layout::Rect;
use ratatui::widgets::ListState;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

pub const MAX_EVENTS: usize = 500;
const MAX_HISTORY: usize = 100;
const TOAST_DURATION: Duration = Duration::from_millis(2500);
const DOUBLE_CLICK_WINDOW: Duration = Duration::from_millis(350);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ActivitySource {
    Http,
    Rpc,
    Server,
    Log,
    Cmd,
}

impl ActivitySource {
    pub fn badge(self) -> &'static str {
        match self {
            Self::Http => "HTTP",
            Self::Rpc => "RPC ",
            Self::Server => "SRV ",
            Self::Log => "LOG ",
            Self::Cmd => "CMD ",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ActivitySeverity {
    Ok,
    Info,
    Warn,
    Error,
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct ServerStats {
    pub rpc_total: u64,
    pub rpc_errors: u64,
}

#[derive(Clone, Debug)]
pub struct Activity {
    pub id: u64,
    pub elapsed: Duration,
    pub source: ActivitySource,
    pub severity: ActivitySeverity,
    pub server_id: Option<String>,
    pub message: String,
}

#[derive(Clone, Debug)]
pub struct Snapshot {
    pub elapsed: Duration,
    pub web_address: String,
    pub rpc_address: String,
    pub db_connected: bool,
    pub http_total: u64,
    pub http_errors: u64,
    pub rpc_total: u64,
    pub rpc_errors: u64,
    pub connected_servers: Vec<String>,
    pub server_stats: BTreeMap<String, ServerStats>,
    pub events: Vec<Activity>,
    pub total_events_seen: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub enum ActivityFilter {
    #[default]
    All,
    Http,
    Rpc,
    Server,
    Log,
    Errors,
}

impl ActivityFilter {
    pub const ALL: [Self; 6] = [
        Self::All,
        Self::Http,
        Self::Rpc,
        Self::Server,
        Self::Log,
        Self::Errors,
    ];

    pub fn key(self) -> char {
        match self {
            Self::All => '1',
            Self::Http => '2',
            Self::Rpc => '3',
            Self::Server => '4',
            Self::Log => '5',
            Self::Errors => '6',
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Http => "HTTP",
            Self::Rpc => "RPC",
            Self::Server => "Server",
            Self::Log => "Log",
            Self::Errors => "Err",
        }
    }

    pub fn includes(self, event: &Activity) -> bool {
        match self {
            Self::All => true,
            Self::Http => event.source == ActivitySource::Http,
            Self::Rpc => event.source == ActivitySource::Rpc,
            Self::Server => event.source == ActivitySource::Server,
            Self::Log => event.source == ActivitySource::Log,
            Self::Errors => event.severity == ActivitySeverity::Error,
        }
    }

    pub fn next(self) -> Self {
        let idx = Self::ALL.iter().position(|&f| f == self).unwrap_or(0);
        Self::ALL[(idx + 1) % Self::ALL.len()]
    }

    pub fn from_digit(ch: char) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.key() == ch)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub enum ActivePane {
    #[default]
    Activity,
    Servers,
}

#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub enum InputMode {
    #[default]
    Normal,
    Search,
    Command,
}

#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub enum Overlay {
    #[default]
    None,
    Detail,
    Help,
}

#[derive(Clone, Debug)]
pub struct Toast {
    pub message: String,
    pub failed: bool,
    pub expires_at: Instant,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    None,
    Quit,
    Copy(String, usize),
    ClearEvents,
    ToggleMouse(bool),
    ExecuteCommand(String),
}

#[derive(Clone, Copy, Default)]
pub struct UiAreas {
    pub header: Rect,
    pub filter_bar: Rect,
    pub filter_pills: [(ActivityFilter, Rect); 6],
    pub activity: Rect,
    pub servers: Rect,
    pub command: Rect,
    pub footer: Rect,
}

pub struct ConsoleState {
    pub filter: ActivityFilter,
    pub pane: ActivePane,
    pub mode: InputMode,
    pub overlay: Overlay,
    pub paused: bool,
    pub paused_snapshot: Option<Snapshot>,
    pub mouse_capture: bool,
    pub search_query: String,
    pub server_filter: Option<String>,
    pub command_input: String,
    pub command_cursor: usize,
    pub command_history: Vec<String>,
    pub history_index: Option<usize>,
    pub activity_anchor_id: Option<u64>,
    pub activity_cursor_id: Option<u64>,
    pub server_anchor: Option<String>,
    pub server_cursor: Option<String>,
    pub activity_list_state: ListState,
    pub server_list_state: ListState,
    pub toast: Option<Toast>,
    dragging: bool,
    last_click: Option<(Instant, u16, u16)>,
}

impl Default for ConsoleState {
    fn default() -> Self {
        Self {
            filter: ActivityFilter::All,
            pane: ActivePane::Activity,
            mode: InputMode::Normal,
            overlay: Overlay::None,
            paused: false,
            paused_snapshot: None,
            mouse_capture: false,
            search_query: String::new(),
            server_filter: None,
            command_input: String::new(),
            command_cursor: 0,
            command_history: Vec::new(),
            history_index: None,
            activity_anchor_id: None,
            activity_cursor_id: None,
            server_anchor: None,
            server_cursor: None,
            activity_list_state: ListState::default(),
            server_list_state: ListState::default(),
            toast: None,
            dragging: false,
            last_click: None,
        }
    }
}

impl ConsoleState {
    pub fn effective_snapshot<'a>(&'a self, live: &'a Snapshot) -> &'a Snapshot {
        if self.paused {
            self.paused_snapshot.as_ref().unwrap_or(live)
        } else {
            live
        }
    }

    pub fn set_toast(&mut self, message: String, failed: bool) {
        self.toast = Some(Toast {
            message,
            failed,
            expires_at: Instant::now() + TOAST_DURATION,
        });
    }

    pub fn active_toast(&self) -> Option<&Toast> {
        self.toast
            .as_ref()
            .filter(|toast| Instant::now() < toast.expires_at)
    }

    pub fn visible_events<'a>(&self, snapshot: &'a Snapshot) -> Vec<&'a Activity> {
        let query = self.search_query.trim().to_ascii_lowercase();
        let server_filter_lower = self.server_filter.as_deref().map(str::to_ascii_lowercase);
        snapshot
            .events
            .iter()
            .rev()
            .filter(|event| self.filter.includes(event))
            .filter(|event| {
                let Some(srv) = self.server_filter.as_deref() else {
                    return true;
                };
                event
                    .server_id
                    .as_deref()
                    .is_some_and(|id| id.eq_ignore_ascii_case(srv))
                    || server_filter_lower
                        .as_deref()
                        .is_some_and(|needle| event.message.to_ascii_lowercase().contains(needle))
            })
            .filter(|event| {
                query.is_empty()
                    || event.message.to_ascii_lowercase().contains(&query)
                    || event.source.badge().to_ascii_lowercase().contains(&query)
            })
            .collect()
    }

    fn toggle_server_filter(&mut self, server: String) {
        if self.server_filter.as_deref() == Some(server.as_str()) {
            self.server_filter = None;
            self.set_toast("Cleared server filter".to_owned(), false);
        } else {
            self.server_filter = Some(server.clone());
            self.clear_selection();
            self.pane = ActivePane::Activity;
            self.set_toast(format!("Filtered activity by {server}"), false);
        }
    }

    pub fn count_for_filter(&self, snapshot: &Snapshot, filter: ActivityFilter) -> usize {
        snapshot
            .events
            .iter()
            .filter(|event| filter.includes(event))
            .count()
    }

    pub fn selected_activity_range(&self, visible: &[&Activity]) -> Option<(usize, usize)> {
        let cursor_id = self.activity_cursor_id?;
        let cursor_idx = visible.iter().position(|e| e.id == cursor_id)?;
        let anchor_idx = self
            .activity_anchor_id
            .and_then(|id| visible.iter().position(|e| e.id == id))
            .unwrap_or(cursor_idx);
        Some((anchor_idx.min(cursor_idx), anchor_idx.max(cursor_idx)))
    }

    pub fn selected_activity_event<'a>(&self, visible: &[&'a Activity]) -> Option<&'a Activity> {
        let cursor_id = self.activity_cursor_id?;
        visible.iter().copied().find(|e| e.id == cursor_id)
    }

    pub fn selected_server_range(&self, servers: &[String]) -> Option<(usize, usize)> {
        let cursor = self.server_cursor.as_ref()?;
        let cursor_idx = servers.iter().position(|s| s == cursor)?;
        let anchor_idx = self
            .server_anchor
            .as_ref()
            .and_then(|a| servers.iter().position(|s| s == a))
            .unwrap_or(cursor_idx);
        Some((anchor_idx.min(cursor_idx), anchor_idx.max(cursor_idx)))
    }

    pub fn selected_text(&self, snapshot: &Snapshot) -> Option<(String, usize)> {
        match self.pane {
            ActivePane::Activity => {
                let visible = self.visible_events(snapshot);
                let (start, end) = self.selected_activity_range(&visible)?;
                let lines: Vec<String> = visible[start..=end]
                    .iter()
                    .map(|event| activity_line(event))
                    .collect();
                Some((lines.join("\n"), end - start + 1))
            }
            ActivePane::Servers => {
                let (start, end) = self.selected_server_range(&snapshot.connected_servers)?;
                let lines: Vec<String> = snapshot.connected_servers[start..=end]
                    .iter()
                    .map(|server| format!("● {server}"))
                    .collect();
                Some((lines.join("\n"), end - start + 1))
            }
        }
    }

    pub fn clear_selection(&mut self) {
        self.activity_anchor_id = None;
        self.activity_cursor_id = None;
        self.server_anchor = None;
        self.server_cursor = None;
        self.activity_list_state.select(None);
        self.server_list_state.select(None);
    }

    pub fn handle_key(&mut self, key: KeyEvent, snapshot: &Snapshot) -> Action {
        if self.overlay != Overlay::None {
            return self.handle_overlay_key(key, snapshot);
        }

        match self.mode {
            InputMode::Search => self.handle_search_key(key),
            InputMode::Command => self.handle_command_key(key),
            InputMode::Normal => self.handle_normal_key(key, snapshot),
        }
    }

    fn handle_overlay_key(&mut self, key: KeyEvent, snapshot: &Snapshot) -> Action {
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') | KeyCode::Enter | KeyCode::Char('?') => {
                self.overlay = Overlay::None;
                Action::None
            }
            KeyCode::Char('y') if self.overlay == Overlay::Detail => {
                let visible = self.visible_events(snapshot);
                if let Some(event) = self.selected_activity_event(&visible) {
                    Action::Copy(activity_line(event), 1)
                } else {
                    Action::None
                }
            }
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.overlay = Overlay::None;
                Action::None
            }
            _ => Action::None,
        }
    }

    fn handle_search_key(&mut self, key: KeyEvent) -> Action {
        match key.code {
            KeyCode::Enter => {
                self.mode = InputMode::Normal;
                Action::None
            }
            KeyCode::Esc => {
                self.search_query.clear();
                self.mode = InputMode::Normal;
                Action::None
            }
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.search_query.clear();
                self.mode = InputMode::Normal;
                Action::None
            }
            KeyCode::Backspace => {
                self.search_query.pop();
                Action::None
            }
            KeyCode::Char(ch) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.search_query.push(ch);
                Action::None
            }
            _ => Action::None,
        }
    }

    fn handle_command_key(&mut self, key: KeyEvent) -> Action {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Esc => {
                self.command_input.clear();
                self.command_cursor = 0;
                self.history_index = None;
                self.mode = InputMode::Normal;
                Action::None
            }
            KeyCode::Char('c') if ctrl => {
                if !self.command_input.is_empty() {
                    self.command_input.clear();
                    self.command_cursor = 0;
                    self.history_index = None;
                } else {
                    self.mode = InputMode::Normal;
                }
                Action::None
            }
            KeyCode::Enter => {
                let submitted = self.command_input.trim().to_owned();
                self.command_input.clear();
                self.command_cursor = 0;
                self.history_index = None;
                self.mode = InputMode::Normal;
                if submitted.is_empty() {
                    return Action::None;
                }
                let redacted = commands::redact_command(&submitted);
                if self.command_history.last().map(String::as_str) != Some(&redacted) {
                    if self.command_history.len() >= MAX_HISTORY {
                        self.command_history.remove(0);
                    }
                    self.command_history.push(redacted);
                }
                Action::ExecuteCommand(submitted)
            }
            KeyCode::Tab => {
                if let Some(completed) = commands::complete_command(&self.command_input) {
                    self.command_input = completed;
                    self.command_cursor = self.command_input.len();
                }
                Action::None
            }
            KeyCode::Left => {
                self.command_cursor = prev_char_boundary(&self.command_input, self.command_cursor);
                Action::None
            }
            KeyCode::Right => {
                self.command_cursor = next_char_boundary(&self.command_input, self.command_cursor);
                Action::None
            }
            KeyCode::Home => {
                self.command_cursor = 0;
                Action::None
            }
            KeyCode::End => {
                self.command_cursor = self.command_input.len();
                Action::None
            }
            KeyCode::Backspace => {
                if self.command_cursor > 0 {
                    let prev = prev_char_boundary(&self.command_input, self.command_cursor);
                    self.command_input.drain(prev..self.command_cursor);
                    self.command_cursor = prev;
                }
                Action::None
            }
            KeyCode::Delete => {
                if self.command_cursor < self.command_input.len() {
                    let next = next_char_boundary(&self.command_input, self.command_cursor);
                    self.command_input.drain(self.command_cursor..next);
                }
                Action::None
            }
            KeyCode::Char('w') if ctrl => {
                let mut idx = self.command_cursor;
                while idx > 0 {
                    let prev = prev_char_boundary(&self.command_input, idx);
                    if !self.command_input[prev..idx]
                        .chars()
                        .next()
                        .is_some_and(char::is_whitespace)
                    {
                        break;
                    }
                    idx = prev;
                }
                while idx > 0 {
                    let prev = prev_char_boundary(&self.command_input, idx);
                    if self.command_input[prev..idx]
                        .chars()
                        .next()
                        .is_some_and(char::is_whitespace)
                    {
                        break;
                    }
                    idx = prev;
                }
                self.command_input.drain(idx..self.command_cursor);
                self.command_cursor = idx;
                Action::None
            }
            KeyCode::Char('u') if ctrl => {
                self.command_input.drain(0..self.command_cursor);
                self.command_cursor = 0;
                Action::None
            }
            KeyCode::Char(' ') if self.command_cursor == 0 => Action::None,
            KeyCode::Up => {
                if !self.command_history.is_empty() {
                    let next_idx = match self.history_index {
                        None => self.command_history.len() - 1,
                        Some(0) => 0,
                        Some(i) => i - 1,
                    };
                    self.history_index = Some(next_idx);
                    self.command_input = self.command_history[next_idx].clone();
                    self.command_cursor = self.command_input.len();
                }
                Action::None
            }
            KeyCode::Down => {
                if let Some(i) = self.history_index {
                    if i + 1 < self.command_history.len() {
                        let next_idx = i + 1;
                        self.history_index = Some(next_idx);
                        self.command_input = self.command_history[next_idx].clone();
                    } else {
                        self.history_index = None;
                        self.command_input.clear();
                    }
                    self.command_cursor = self.command_input.len();
                }
                Action::None
            }
            KeyCode::Char(ch) if !ctrl => {
                self.command_input.insert(self.command_cursor, ch);
                self.command_cursor += ch.len_utf8();
                Action::None
            }
            _ => Action::None,
        }
    }

    fn handle_normal_key(&mut self, key: KeyEvent, snapshot: &Snapshot) -> Action {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let shift = key.modifiers.contains(KeyModifiers::SHIFT);

        if ctrl && key.code == KeyCode::Char('c') {
            if let Some((text, count)) = self.selected_text(snapshot) {
                return Action::Copy(text, count);
            }
            return Action::Quit;
        }

        match key.code {
            KeyCode::Char('q') => Action::Quit,
            KeyCode::Char(':') => {
                self.mode = InputMode::Command;
                self.history_index = None;
                Action::None
            }
            KeyCode::Char('/') => {
                self.mode = InputMode::Search;
                Action::None
            }
            KeyCode::Char('?') => {
                self.overlay = Overlay::Help;
                Action::None
            }
            KeyCode::Tab | KeyCode::Left | KeyCode::Right | KeyCode::Char('h' | 'l') => {
                self.pane = match self.pane {
                    ActivePane::Activity => ActivePane::Servers,
                    ActivePane::Servers => ActivePane::Activity,
                };
                match self.pane {
                    ActivePane::Servers => {
                        if self.server_cursor.is_none() {
                            if let Some(first) = snapshot.connected_servers.first().cloned() {
                                self.server_anchor = Some(first.clone());
                                self.server_cursor = Some(first);
                                self.server_list_state.select(Some(0));
                            }
                        }
                    }
                    ActivePane::Activity => {
                        self.server_anchor = None;
                        self.server_cursor = None;
                        self.server_list_state.select(None);
                    }
                }
                Action::None
            }
            KeyCode::Up => {
                self.move_cursor(-1, shift, snapshot);
                Action::None
            }
            KeyCode::Down => {
                self.move_cursor(1, shift, snapshot);
                Action::None
            }
            KeyCode::Char('k') => {
                self.move_cursor(-1, false, snapshot);
                Action::None
            }
            KeyCode::Char('K') => {
                self.move_cursor(-1, true, snapshot);
                Action::None
            }
            KeyCode::Char('j') => {
                self.move_cursor(1, false, snapshot);
                Action::None
            }
            KeyCode::Char('J') => {
                self.move_cursor(1, true, snapshot);
                Action::None
            }
            KeyCode::PageUp => {
                self.move_cursor(-10, shift, snapshot);
                Action::None
            }
            KeyCode::PageDown => {
                self.move_cursor(10, shift, snapshot);
                Action::None
            }
            KeyCode::Home | KeyCode::Char('g') => {
                self.jump_cursor(false, snapshot);
                Action::None
            }
            KeyCode::End | KeyCode::Char('G') => {
                self.jump_cursor(true, snapshot);
                Action::None
            }
            KeyCode::Char('f') => {
                self.filter = self.filter.next();
                self.clear_selection();
                Action::None
            }
            KeyCode::Char(ch) if ActivityFilter::from_digit(ch).is_some() => {
                if let Some(filter) = ActivityFilter::from_digit(ch) {
                    self.filter = filter;
                    self.clear_selection();
                }
                Action::None
            }
            KeyCode::Enter => {
                match self.pane {
                    ActivePane::Activity => {
                        let visible = self.visible_events(snapshot);
                        if self.selected_activity_event(&visible).is_some() {
                            self.overlay = Overlay::Detail;
                        }
                    }
                    ActivePane::Servers => {
                        if let Some(srv) = self.server_cursor.clone() {
                            self.toggle_server_filter(srv);
                        }
                    }
                }
                Action::None
            }
            KeyCode::Char('y') => {
                if let Some((text, count)) = self.selected_text(snapshot) {
                    Action::Copy(text, count)
                } else {
                    Action::None
                }
            }
            KeyCode::Char(' ' | 'p') => {
                self.paused = !self.paused;
                if self.paused {
                    self.paused_snapshot = Some(snapshot.clone());
                    self.set_toast("Stream paused".to_owned(), false);
                } else {
                    self.paused_snapshot = None;
                    self.set_toast("Stream resumed".to_owned(), false);
                }
                Action::None
            }
            KeyCode::Char('c') => {
                self.paused = false;
                self.paused_snapshot = None;
                self.clear_selection();
                Action::ClearEvents
            }
            KeyCode::Char('m') => {
                self.mouse_capture = !self.mouse_capture;
                Action::ToggleMouse(self.mouse_capture)
            }
            KeyCode::Esc => {
                if self.activity_cursor_id.is_some() || self.server_cursor.is_some() {
                    self.clear_selection();
                } else if !self.search_query.is_empty() {
                    self.search_query.clear();
                } else if self.server_filter.is_some() {
                    self.server_filter = None;
                } else if self.filter != ActivityFilter::All {
                    self.filter = ActivityFilter::All;
                }
                Action::None
            }
            _ => Action::None,
        }
    }

    pub fn handle_mouse(
        &mut self,
        mouse: MouseEvent,
        areas: UiAreas,
        snapshot: &Snapshot,
    ) -> Action {
        if self.overlay != Overlay::None {
            if matches!(mouse.kind, MouseEventKind::Down(MouseButton::Left)) {
                self.overlay = Overlay::None;
            }
            return Action::None;
        }

        let x = mouse.column;
        let y = mouse.row;
        match mouse.kind {
            MouseEventKind::Down(MouseButton::Left) => {
                for (filter, rect) in areas.filter_pills {
                    if contains(rect, x, y) {
                        self.filter = filter;
                        self.clear_selection();
                        self.mode = InputMode::Normal;
                        return Action::None;
                    }
                }
                if contains(areas.command, x, y) {
                    self.mode = InputMode::Command;
                    return Action::None;
                }
                if contains(areas.activity, x, y) {
                    self.mode = InputMode::Normal;
                    self.pane = ActivePane::Activity;
                    let visible = self.visible_events(snapshot);
                    if y > areas.activity.y && y < areas.activity.y + areas.activity.height - 1 {
                        let row =
                            (y - areas.activity.y - 1) as usize + self.activity_list_state.offset();
                        if let Some(event) = visible.get(row) {
                            let is_double = self.last_click.is_some_and(|(at, lx, ly)| {
                                at.elapsed() <= DOUBLE_CLICK_WINDOW && lx == x && ly == y
                            });
                            self.last_click = Some((Instant::now(), x, y));

                            let extend = mouse.modifiers.contains(KeyModifiers::SHIFT);
                            if !extend || self.activity_anchor_id.is_none() {
                                self.activity_anchor_id = Some(event.id);
                            }
                            self.activity_cursor_id = Some(event.id);
                            self.activity_list_state.select(Some(row));
                            self.dragging = true;
                            if is_double {
                                self.overlay = Overlay::Detail;
                                self.dragging = false;
                            }
                        }
                    }
                    return Action::None;
                }
                if contains(areas.servers, x, y) {
                    self.mode = InputMode::Normal;
                    self.pane = ActivePane::Servers;
                    if y > areas.servers.y && y < areas.servers.y + areas.servers.height - 1 {
                        let row =
                            (y - areas.servers.y - 1) as usize + self.server_list_state.offset();
                        if let Some(server) = snapshot.connected_servers.get(row) {
                            let is_double = self.last_click.is_some_and(|(at, lx, ly)| {
                                at.elapsed() <= DOUBLE_CLICK_WINDOW && lx == x && ly == y
                            });
                            self.last_click = Some((Instant::now(), x, y));

                            let extend = mouse.modifiers.contains(KeyModifiers::SHIFT);
                            if !extend || self.server_anchor.is_none() {
                                self.server_anchor = Some(server.clone());
                            }
                            self.server_cursor = Some(server.clone());
                            self.server_list_state.select(Some(row));
                            self.dragging = true;
                            if is_double {
                                self.toggle_server_filter(server.clone());
                                self.dragging = false;
                            }
                        }
                    }
                    return Action::None;
                }
            }
            MouseEventKind::Drag(MouseButton::Left) if self.dragging => match self.pane {
                ActivePane::Activity if contains(areas.activity, x, y) => {
                    let visible = self.visible_events(snapshot);
                    let row = (y.saturating_sub(areas.activity.y + 1)) as usize
                        + self.activity_list_state.offset();
                    if let Some(event) = visible.get(row.min(visible.len().saturating_sub(1))) {
                        self.activity_cursor_id = Some(event.id);
                        self.activity_list_state.select(Some(row));
                    }
                }
                ActivePane::Servers if contains(areas.servers, x, y) => {
                    let row = (y.saturating_sub(areas.servers.y + 1)) as usize
                        + self.server_list_state.offset();
                    if let Some(server) = snapshot
                        .connected_servers
                        .get(row.min(snapshot.connected_servers.len().saturating_sub(1)))
                    {
                        self.server_cursor = Some(server.clone());
                        self.server_list_state.select(Some(row));
                    }
                }
                _ => {}
            },
            MouseEventKind::Up(MouseButton::Left) => {
                self.dragging = false;
            }
            MouseEventKind::ScrollUp => {
                if contains(areas.servers, x, y) {
                    self.pane = ActivePane::Servers;
                } else {
                    self.pane = ActivePane::Activity;
                }
                self.move_cursor(-3, false, snapshot);
            }
            MouseEventKind::ScrollDown => {
                if contains(areas.servers, x, y) {
                    self.pane = ActivePane::Servers;
                } else {
                    self.pane = ActivePane::Activity;
                }
                self.move_cursor(3, false, snapshot);
            }
            _ => {}
        }
        Action::None
    }

    pub fn sync_list_states(&mut self, snapshot: &Snapshot) {
        let visible = self.visible_events(snapshot);
        if let Some(cursor_id) = self.activity_cursor_id {
            if let Some(idx) = visible.iter().position(|e| e.id == cursor_id) {
                self.activity_list_state.select(Some(idx));
            } else {
                self.activity_list_state.select(None);
            }
        }
        if let Some(cursor_srv) = self.server_cursor.as_ref() {
            if let Some(idx) = snapshot
                .connected_servers
                .iter()
                .position(|s| s == cursor_srv)
            {
                self.server_list_state.select(Some(idx));
            } else {
                self.server_list_state.select(None);
            }
        }
    }

    fn move_cursor(&mut self, delta: isize, extend: bool, snapshot: &Snapshot) {
        match self.pane {
            ActivePane::Activity => {
                let visible = self.visible_events(snapshot);
                if visible.is_empty() {
                    return;
                }
                let current = self
                    .activity_cursor_id
                    .and_then(|id| visible.iter().position(|e| e.id == id));
                let next_idx = match current {
                    None => {
                        if delta >= 0 {
                            0
                        } else {
                            visible.len() - 1
                        }
                    }
                    Some(idx) => idx.saturating_add_signed(delta).min(visible.len() - 1),
                };
                let next_id = visible[next_idx].id;
                if !extend || self.activity_anchor_id.is_none() {
                    self.activity_anchor_id = Some(next_id);
                }
                self.activity_cursor_id = Some(next_id);
                self.activity_list_state.select(Some(next_idx));
            }
            ActivePane::Servers => {
                let servers = &snapshot.connected_servers;
                if servers.is_empty() {
                    return;
                }
                let current = self
                    .server_cursor
                    .as_ref()
                    .and_then(|s| servers.iter().position(|item| item == s));
                let next_idx = match current {
                    None => {
                        if delta >= 0 {
                            0
                        } else {
                            servers.len() - 1
                        }
                    }
                    Some(idx) => idx.saturating_add_signed(delta).min(servers.len() - 1),
                };
                let next_server = servers[next_idx].clone();
                if !extend || self.server_anchor.is_none() {
                    self.server_anchor = Some(next_server.clone());
                }
                self.server_cursor = Some(next_server);
                self.server_list_state.select(Some(next_idx));
            }
        }
    }

    fn jump_cursor(&mut self, to_end: bool, snapshot: &Snapshot) {
        match self.pane {
            ActivePane::Activity => {
                let visible = self.visible_events(snapshot);
                if visible.is_empty() {
                    return;
                }
                let idx = if to_end { visible.len() - 1 } else { 0 };
                let id = visible[idx].id;
                self.activity_anchor_id = Some(id);
                self.activity_cursor_id = Some(id);
                self.activity_list_state.select(Some(idx));
            }
            ActivePane::Servers => {
                let servers = &snapshot.connected_servers;
                if servers.is_empty() {
                    return;
                }
                let idx = if to_end { servers.len() - 1 } else { 0 };
                let srv = servers[idx].clone();
                self.server_anchor = Some(srv.clone());
                self.server_cursor = Some(srv);
                self.server_list_state.select(Some(idx));
            }
        }
    }
}

pub fn activity_line(event: &Activity) -> String {
    format!(
        "{} {} {}",
        format_duration(event.elapsed),
        event.source.badge().trim(),
        event.message
    )
}

pub fn format_duration(duration: Duration) -> String {
    let seconds = duration.as_secs();
    format!(
        "{:02}:{:02}:{:02}",
        seconds / 3600,
        (seconds / 60) % 60,
        seconds % 60
    )
}

fn contains(area: Rect, x: u16, y: u16) -> bool {
    x >= area.x
        && x < area.x.saturating_add(area.width)
        && y >= area.y
        && y < area.y.saturating_add(area.height)
}

fn prev_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len());
    while i > 0 {
        i -= 1;
        if s.is_char_boundary(i) {
            return i;
        }
    }
    0
}

fn next_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len());
    while i < s.len() {
        i += 1;
        if s.is_char_boundary(i) {
            return i;
        }
    }
    s.len()
}
