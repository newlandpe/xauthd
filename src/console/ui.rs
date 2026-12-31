use crate::console::commands;
use crate::console::state::{
    format_duration, ActivePane, Activity, ActivityFilter, ActivitySeverity, ActivitySource,
    ConsoleState, InputMode, Overlay, Snapshot, UiAreas,
};
use ratatui::layout::{Constraint, Layout, Margin, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Clear, List, ListItem, Paragraph, Scrollbar, ScrollbarOrientation,
    ScrollbarState, Wrap,
};
use ratatui::Frame;

pub fn compute_areas(area: Rect) -> UiAreas {
    let header_height = if area.width < 78 { 4 } else { 3 };
    let rows = Layout::vertical([
        Constraint::Length(header_height),
        Constraint::Length(1),
        Constraint::Min(5),
        Constraint::Length(3),
        Constraint::Length(1),
    ])
    .split(area);

    let (activity, servers) = if area.width >= 84 {
        let cols = Layout::horizontal([Constraint::Percentage(72), Constraint::Percentage(28)])
            .split(rows[2]);
        (cols[0], cols[1])
    } else {
        let split = Layout::vertical([Constraint::Percentage(70), Constraint::Percentage(30)])
            .split(rows[2]);
        (split[0], split[1])
    };

    UiAreas {
        header: rows[0],
        filter_bar: rows[1],
        filter_pills: [(ActivityFilter::All, Rect::default()); 6],
        activity,
        servers,
        command: rows[3],
        footer: rows[4],
    }
}

pub fn render(frame: &mut Frame<'_>, live: &Snapshot, state: &mut ConsoleState) -> UiAreas {
    let area = frame.area();
    let mut areas = compute_areas(area);

    if area.width < 40 || area.height < 12 {
        let msg = Paragraph::new("Terminal too small (min 40x12)")
            .style(Style::default().fg(Color::Yellow))
            .centered();
        frame.render_widget(msg, centered_rect(area, 34, 3));
        return areas;
    }

    let snapshot = state.effective_snapshot(live).clone();
    state.sync_list_states(&snapshot);

    render_header(frame, areas.header, live, &snapshot, state);
    areas.filter_pills = render_filter_bar(frame, areas.filter_bar, &snapshot, state);
    render_activity(frame, areas.activity, &snapshot, state);
    render_servers(frame, areas.servers, &snapshot, state);
    render_command(frame, areas.command, state);
    render_footer(frame, areas.footer, state);

    match state.overlay {
        Overlay::None => {}
        Overlay::Detail => render_detail_overlay(frame, area, &snapshot, state),
        Overlay::Help => render_help_overlay(frame, area),
    }

    areas
}

fn render_header(
    frame: &mut Frame<'_>,
    area: Rect,
    live: &Snapshot,
    snapshot: &Snapshot,
    state: &ConsoleState,
) {
    let mut right_title = Vec::new();
    if state.mouse_capture {
        right_title.push(Span::styled(
            " [Mouse] ",
            Style::default()
                .fg(Color::Cyan)
                .remove_modifier(Modifier::DIM),
        ));
    }
    if state.paused {
        let queued = live
            .total_events_seen
            .saturating_sub(snapshot.total_events_seen);
        right_title.push(Span::styled(
            format!(
                " ⏸ PAUSED (+{queued})  {} ",
                format_duration(snapshot.elapsed)
            ),
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD)
                .remove_modifier(Modifier::DIM),
        ));
    } else {
        right_title.push(Span::styled(
            format!(" ● RUNNING  {} ", format_duration(snapshot.elapsed)),
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD)
                .remove_modifier(Modifier::DIM),
        ));
    }

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(
            Style::default()
                .fg(Color::DarkGray)
                .add_modifier(Modifier::DIM),
        )
        .title(Line::from(vec![
            Span::styled(
                " xauthd",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD)
                    .remove_modifier(Modifier::DIM),
            ),
            Span::styled(
                " · Authentication Core ",
                Style::default()
                    .fg(Color::DarkGray)
                    .remove_modifier(Modifier::DIM),
            ),
        ]))
        .title_top(Line::from(right_title).right_aligned());

    let inner = block.inner(area);
    frame.render_widget(block, area);

    let db_span = if snapshot.db_connected {
        Span::styled("DB ok", Style::default().fg(Color::Green))
    } else {
        Span::styled("DB connecting", Style::default().fg(Color::Yellow))
    };
    let left_line = Line::from(vec![
        Span::styled("Web ", Style::default().fg(Color::DarkGray)),
        Span::raw(&snapshot.web_address),
        Span::styled(" · RPC ", Style::default().fg(Color::DarkGray)),
        Span::raw(&snapshot.rpc_address),
        Span::styled(" · ", Style::default().fg(Color::DarkGray)),
        db_span,
    ]);

    let http_err_style = if snapshot.http_errors > 0 {
        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::DarkGray)
    };
    let rpc_err_style = if snapshot.rpc_errors > 0 {
        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::DarkGray)
    };
    let right_line = Line::from(vec![
        Span::styled("HTTP ", Style::default().fg(Color::Cyan)),
        Span::raw(format!("{} ", snapshot.http_total)),
        Span::styled(format!("({} err)", snapshot.http_errors), http_err_style),
        Span::styled(" · ", Style::default().fg(Color::DarkGray)),
        Span::styled("RPC ", Style::default().fg(Color::Blue)),
        Span::raw(format!("{} ", snapshot.rpc_total)),
        Span::styled(format!("({} err)", snapshot.rpc_errors), rpc_err_style),
    ]);

    if inner.height >= 2 {
        let lines = Layout::vertical([Constraint::Length(1), Constraint::Length(1)]).split(inner);
        frame.render_widget(Paragraph::new(left_line), lines[0]);
        frame.render_widget(Paragraph::new(right_line), lines[1]);
    } else {
        let cols = Layout::horizontal([Constraint::Min(20), Constraint::Length(34)]).split(inner);
        frame.render_widget(Paragraph::new(left_line), cols[0]);
        frame.render_widget(Paragraph::new(right_line.right_aligned()), cols[1]);
    }
}

fn render_filter_bar(
    frame: &mut Frame<'_>,
    area: Rect,
    snapshot: &Snapshot,
    state: &ConsoleState,
) -> [(ActivityFilter, Rect); 6] {
    let mut pills = [(ActivityFilter::All, Rect::default()); 6];
    let mut x = area.x;
    let right_reserve: u16 = if state.mode != InputMode::Search && !state.search_query.is_empty() {
        (state.search_query.chars().count() as u16 + 6).min(area.width / 2)
    } else {
        10
    };
    let pills_max_x = area.x + area.width.saturating_sub(right_reserve);

    for (idx, filter) in ActivityFilter::ALL.into_iter().enumerate() {
        let count = state.count_for_filter(snapshot, filter);
        let text = format!(" {} {} {} ", filter.key(), filter.label(), count);
        let width = text.chars().count() as u16;
        if x.saturating_add(width) > pills_max_x {
            break;
        }
        let rect = Rect::new(x, area.y, width, 1);
        pills[idx] = (filter, rect);

        let style = if state.filter == filter {
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::REVERSED | Modifier::BOLD)
        } else if filter == ActivityFilter::Errors && count > 0 {
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
        } else if count > 0 {
            Style::default().fg(Color::Reset)
        } else {
            Style::default().fg(Color::DarkGray)
        };
        frame.render_widget(Paragraph::new(Span::styled(text, style)), rect);
        x = x.saturating_add(width + 1);
    }

    let search_rect = Rect::new(
        pills_max_x,
        area.y,
        area.width.saturating_sub(pills_max_x - area.x),
        1,
    );
    let search_line = if state.mode == InputMode::Search {
        Line::from(vec![Span::styled(
            "/ search ",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )])
    } else if !state.search_query.is_empty() {
        Line::from(vec![Span::styled(
            format!("/ {} ", state.search_query),
            Style::default().fg(Color::Cyan),
        )])
    } else {
        Line::from(vec![Span::styled(
            "/ search ",
            Style::default().fg(Color::DarkGray),
        )])
    };
    frame.render_widget(Paragraph::new(search_line.right_aligned()), search_rect);

    pills
}

fn render_activity(
    frame: &mut Frame<'_>,
    area: Rect,
    snapshot: &Snapshot,
    state: &mut ConsoleState,
) {
    let visible = state.visible_events(snapshot);
    let total = snapshot.events.len();
    let shown = visible.len();
    let title_body = if let Some(srv) = &state.server_filter {
        format!("Activity · {srv} ({shown}/{total})")
    } else if shown == total {
        format!("Activity ({shown})")
    } else {
        format!("Activity ({shown}/{total})")
    };

    let focused = state.pane == ActivePane::Activity && state.mode == InputMode::Normal;
    let border_style = if focused {
        Style::default().fg(Color::Blue)
    } else {
        Style::default()
            .fg(Color::DarkGray)
            .add_modifier(Modifier::DIM)
    };
    let title = if focused {
        format!(" ▸ {title_body} ")
    } else {
        format!(" {title_body} ")
    };
    let title_style = if focused {
        Style::default()
            .fg(Color::Blue)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::DarkGray)
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .title(Span::styled(title, title_style));

    if visible.is_empty() {
        let empty = if snapshot.events.is_empty() {
            "Waiting for HTTP, RPC, or server activity..."
        } else {
            "No matching events"
        };
        let p = Paragraph::new(empty)
            .style(Style::default().fg(Color::DarkGray))
            .block(block);
        frame.render_widget(p, area);
        return;
    }

    let selected_range = state.selected_activity_range(&visible);
    let items: Vec<ListItem> = visible
        .iter()
        .enumerate()
        .map(|(index, event)| {
            let is_cursor = state.activity_cursor_id == Some(event.id);
            let is_selected =
                selected_range.is_some_and(|(start, end)| (start..=end).contains(&index));
            let line = format_event_line(event, is_cursor, is_selected);
            let item = ListItem::new(line);
            if is_selected {
                item.style(selected_row_style(event.severity))
            } else {
                item
            }
        })
        .collect();

    let list = List::new(items).block(block);
    frame.render_stateful_widget(list, area, &mut state.activity_list_state);

    let inner_height = area.height.saturating_sub(2) as usize;
    if shown > inner_height {
        let mut scrollbar_state =
            list_scrollbar_state(shown, inner_height, state.activity_list_state.offset());
        frame.render_stateful_widget(
            Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(None)
                .end_symbol(None)
                .thumb_symbol("┃")
                .track_symbol(Some("│"))
                .thumb_style(if focused {
                    Style::default().fg(Color::Blue)
                } else {
                    Style::default()
                        .fg(Color::DarkGray)
                        .add_modifier(Modifier::DIM)
                })
                .track_style(
                    Style::default()
                        .fg(Color::DarkGray)
                        .add_modifier(Modifier::DIM),
                ),
            area.inner(Margin {
                horizontal: 0,
                vertical: 1,
            }),
            &mut scrollbar_state,
        );
    }
}

fn selected_row_style(severity: ActivitySeverity) -> Style {
    match severity {
        ActivitySeverity::Error => Style::default()
            .fg(Color::Red)
            .add_modifier(Modifier::REVERSED),
        ActivitySeverity::Warn => Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::REVERSED),
        ActivitySeverity::Ok | ActivitySeverity::Info => {
            Style::default().add_modifier(Modifier::REVERSED)
        }
    }
}

fn split_log_target(message: &str) -> Option<(&str, &str)> {
    let (prefix, body) = message.split_once(": ")?;
    if !prefix.is_empty()
        && prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b':')
    {
        Some((prefix, body))
    } else {
        None
    }
}

fn format_event_line(event: &Activity, is_cursor: bool, is_selected: bool) -> Line<'static> {
    let cursor = if is_cursor { "▸" } else { " " };
    let time = format!("{} ", format_duration(event.elapsed));
    let badge = format!("{} ", event.source.badge());

    if is_selected {
        return Line::from(vec![
            Span::styled(cursor, Style::default().add_modifier(Modifier::BOLD)),
            Span::raw(time),
            Span::styled(badge, Style::default().add_modifier(Modifier::BOLD)),
            Span::raw(event.message.clone()),
        ]);
    }

    let source_color = match event.source {
        ActivitySource::Http => Color::Cyan,
        ActivitySource::Rpc => Color::Blue,
        ActivitySource::Server => Color::Magenta,
        ActivitySource::Log => match event.severity {
            ActivitySeverity::Error => Color::Red,
            ActivitySeverity::Warn => Color::Yellow,
            _ => Color::DarkGray,
        },
        ActivitySource::Cmd => Color::Green,
    };

    let mut spans = vec![
        Span::styled(
            cursor,
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(time, Style::default().fg(Color::DarkGray)),
        Span::styled(
            badge,
            Style::default()
                .fg(source_color)
                .add_modifier(Modifier::BOLD),
        ),
    ];

    match event.severity {
        ActivitySeverity::Error => {
            spans.push(Span::styled(
                event.message.clone(),
                Style::default().fg(Color::Red),
            ));
        }
        ActivitySeverity::Warn => {
            spans.push(Span::styled(
                event.message.clone(),
                Style::default().fg(Color::Yellow),
            ));
        }
        ActivitySeverity::Info if event.source == ActivitySource::Log => {
            if let Some((target, body)) = split_log_target(&event.message) {
                spans.push(Span::styled(
                    format!("{target}: "),
                    Style::default().fg(Color::DarkGray),
                ));
                spans.push(Span::styled(
                    body.to_owned(),
                    Style::default().fg(Color::Reset),
                ));
            } else {
                spans.push(Span::styled(
                    event.message.clone(),
                    Style::default().fg(Color::Reset),
                ));
            }
        }
        ActivitySeverity::Ok | ActivitySeverity::Info => {
            spans.push(Span::styled(
                event.message.clone(),
                Style::default().fg(Color::Reset),
            ));
        }
    }

    Line::from(spans)
}

fn render_servers(
    frame: &mut Frame<'_>,
    area: Rect,
    snapshot: &Snapshot,
    state: &mut ConsoleState,
) {
    let count = snapshot.connected_servers.len();
    let focused = state.pane == ActivePane::Servers && state.mode == InputMode::Normal;
    let border_style = if focused {
        Style::default().fg(Color::Blue)
    } else {
        Style::default()
            .fg(Color::DarkGray)
            .add_modifier(Modifier::DIM)
    };
    let title = if focused {
        format!(" ▸ Servers ({count}) ")
    } else {
        format!(" Servers ({count}) ")
    };
    let title_style = if focused {
        Style::default()
            .fg(Color::Blue)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::DarkGray)
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .title(Span::styled(title, title_style));

    if snapshot.connected_servers.is_empty() {
        let p = Paragraph::new("No servers connected")
            .style(Style::default().fg(Color::DarkGray))
            .block(block);
        frame.render_widget(p, area);
        return;
    }

    let selected_range = state.selected_server_range(&snapshot.connected_servers);
    let items: Vec<ListItem> = snapshot
        .connected_servers
        .iter()
        .enumerate()
        .map(|(index, server)| {
            let is_cursor = state.server_cursor.as_deref() == Some(server.as_str());
            let is_selected =
                selected_range.is_some_and(|(start, end)| (start..=end).contains(&index));
            let cursor = if is_cursor { "▸" } else { " " };
            let stats = snapshot
                .server_stats
                .get(server)
                .copied()
                .unwrap_or_default();
            let is_filtered = state.server_filter.as_deref() == Some(server.as_str());
            if is_selected {
                let mut suffix = String::new();
                if stats.rpc_total > 0 {
                    suffix.push_str(&format!(" {} rpc", stats.rpc_total));
                    if stats.rpc_errors > 0 {
                        suffix.push_str(&format!(" ({} err)", stats.rpc_errors));
                    }
                }
                if is_filtered {
                    suffix.push_str(" [filter]");
                }
                let mut spans = vec![
                    Span::styled(cursor, Style::default().add_modifier(Modifier::BOLD)),
                    Span::styled("● ", Style::default().add_modifier(Modifier::BOLD)),
                    Span::raw(server.clone()),
                ];
                if !suffix.is_empty() {
                    spans.push(Span::raw(suffix));
                }
                ListItem::new(Line::from(spans))
                    .style(Style::default().add_modifier(Modifier::REVERSED))
            } else {
                let name_style = if is_filtered {
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(Color::Reset)
                };
                let mut spans = vec![
                    Span::styled(cursor, Style::default().fg(Color::Cyan)),
                    Span::styled("● ", Style::default().fg(Color::Green)),
                    Span::styled(server.clone(), name_style),
                ];
                if stats.rpc_total > 0 {
                    spans.push(Span::styled(
                        format!(" {} rpc", stats.rpc_total),
                        Style::default().fg(Color::DarkGray),
                    ));
                    if stats.rpc_errors > 0 {
                        spans.push(Span::styled(
                            format!(" ({} err)", stats.rpc_errors),
                            Style::default().fg(Color::Red),
                        ));
                    }
                }
                if is_filtered {
                    spans.push(Span::styled(
                        " [filter]",
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::BOLD),
                    ));
                }
                ListItem::new(Line::from(spans))
            }
        })
        .collect();

    let list = List::new(items).block(block);
    frame.render_stateful_widget(list, area, &mut state.server_list_state);

    let inner_height = area.height.saturating_sub(2) as usize;
    if count > inner_height {
        let mut scrollbar_state =
            list_scrollbar_state(count, inner_height, state.server_list_state.offset());
        frame.render_stateful_widget(
            Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(None)
                .end_symbol(None)
                .thumb_symbol("┃")
                .track_symbol(Some("│"))
                .thumb_style(if focused {
                    Style::default().fg(Color::Blue)
                } else {
                    Style::default()
                        .fg(Color::DarkGray)
                        .add_modifier(Modifier::DIM)
                })
                .track_style(
                    Style::default()
                        .fg(Color::DarkGray)
                        .add_modifier(Modifier::DIM),
                ),
            area.inner(Margin {
                horizontal: 0,
                vertical: 1,
            }),
            &mut scrollbar_state,
        );
    }
}

fn list_scrollbar_state(
    item_count: usize,
    viewport_height: usize,
    offset: usize,
) -> ScrollbarState {
    // ListState::offset() ranges over the valid viewport positions, not every item.
    let max_offset = item_count.saturating_sub(viewport_height);
    ScrollbarState::new(max_offset.saturating_add(1))
        .viewport_content_length(viewport_height)
        .position(offset.min(max_offset))
}

fn render_command(frame: &mut Frame<'_>, area: Rect, state: &ConsoleState) {
    let command_focused = state.mode == InputMode::Command;
    let search_focused = state.mode == InputMode::Search;
    let focused = command_focused || search_focused;
    let title = if search_focused {
        " ▸ Search · Enter keep · Esc clear "
    } else if command_focused {
        " ▸ Command · Enter run · Tab complete · Esc cancel "
    } else {
        " Command "
    };
    let border_style = if focused {
        Style::default().fg(Color::Yellow)
    } else {
        Style::default()
            .fg(Color::DarkGray)
            .add_modifier(Modifier::DIM)
    };
    let title_style = if focused {
        Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::DarkGray)
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .title(Span::styled(title, title_style));

    let inner = block.inner(area);
    frame.render_widget(block, area);

    if search_focused {
        let line = Line::from(vec![
            Span::styled(
                "/ ",
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(&state.search_query, Style::default().fg(Color::Yellow)),
        ]);
        let cursor_column = 2 + state.search_query.chars().count() as u16;
        let scroll = cursor_column.saturating_sub(inner.width.saturating_sub(1));
        let cursor_x = inner.x + cursor_column.saturating_sub(scroll).min(inner.width - 1);
        frame.render_widget(Paragraph::new(line).scroll((0, scroll)), inner);
        frame.set_cursor_position((cursor_x, inner.y));
    } else if command_focused {
        let hint = commands::command_hint(&state.command_input);
        let line = Line::from(vec![
            Span::styled(
                "> ",
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(&state.command_input),
            Span::styled(hint, Style::default().fg(Color::DarkGray)),
        ]);
        frame.render_widget(Paragraph::new(line), inner);

        let before_cursor =
            &state.command_input[..state.command_cursor.min(state.command_input.len())];
        let col_offset = 2 + before_cursor.chars().count() as u16;
        let cursor_x = inner
            .x
            .saturating_add(col_offset.min(inner.width.saturating_sub(1)));
        frame.set_cursor_position((cursor_x, inner.y));
    } else {
        let placeholder = Line::from(vec![
            Span::styled("> ", Style::default().fg(Color::DarkGray)),
            Span::styled(
                "Press : to run commands (status, servers, unban, reset-password, stop...)",
                Style::default().fg(Color::DarkGray),
            ),
        ]);
        frame.render_widget(Paragraph::new(placeholder), inner);
    }
}

fn render_footer(frame: &mut Frame<'_>, area: Rect, state: &ConsoleState) {
    if let Some(toast) = state.active_toast() {
        let (symbol, color) = if toast.failed {
            ("✗", Color::Red)
        } else {
            ("✓", Color::Green)
        };
        let line = Line::from(vec![Span::styled(
            format!(" {symbol} {} ", toast.message),
            Style::default().fg(color).add_modifier(Modifier::BOLD),
        )]);
        frame.render_widget(Paragraph::new(line), area);
        return;
    }

    let text = match state.mode {
        InputMode::Command => {
            " [Enter] Run  [Tab] Complete  [↑↓] History  [Ctrl+W] Del word  [Esc] Cancel "
        }
        InputMode::Search => " [Enter] Keep filter  [Backspace] Delete  [Esc] Clear ",
        InputMode::Normal if area.width >= 96 => {
            if state.pane == ActivePane::Servers {
                " [↑↓] Nav  [Tab] Pane  [1-6] Filter  [/] Search  [:] Cmd  [Enter] Filter server  [y] Copy  [Space] Pause  [m] Mouse  [?] Help  [q] Quit "
            } else {
                " [↑↓] Nav  [Tab] Pane  [1-6] Filter  [/] Search  [:] Cmd  [Enter] Detail  [y] Copy  [Space] Pause  [m] Mouse  [?] Help  [q] Quit "
            }
        }
        InputMode::Normal => {
            " [↑↓] Nav  [1-6] Filter  [/] Search  [:] Cmd  [Space] Pause  [?] Help  [q] Quit "
        }
    };
    frame.render_widget(
        Paragraph::new(Span::styled(text, Style::default().fg(Color::DarkGray))),
        area,
    );
}

fn render_detail_overlay(
    frame: &mut Frame<'_>,
    area: Rect,
    snapshot: &Snapshot,
    state: &ConsoleState,
) {
    let visible = state.visible_events(snapshot);
    let Some(event) = state.selected_activity_event(&visible) else {
        return;
    };
    let height = if event.server_id.is_some() { 11 } else { 10 };
    let popup = centered_rect(area, area.width.saturating_sub(8).min(78), height);
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Color::Cyan))
        .title(Span::styled(
            " Event detail · [y] Copy · [Esc] Close ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ));

    let mut lines = vec![
        Line::from(vec![
            Span::styled("Time:     ", Style::default().fg(Color::DarkGray)),
            Span::raw(format_duration(event.elapsed)),
        ]),
        Line::from(vec![
            Span::styled("Source:   ", Style::default().fg(Color::DarkGray)),
            Span::raw(event.source.badge().trim()),
        ]),
        Line::from(vec![
            Span::styled("Severity: ", Style::default().fg(Color::DarkGray)),
            Span::raw(format!("{:?}", event.severity)),
        ]),
    ];
    if let Some(srv) = &event.server_id {
        lines.push(Line::from(vec![
            Span::styled("Server:   ", Style::default().fg(Color::DarkGray)),
            Span::raw(srv.clone()),
        ]));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(event.message.clone()));
    let paragraph = Paragraph::new(lines)
        .block(block)
        .wrap(Wrap { trim: false });
    frame.render_widget(paragraph, popup);
}

fn render_help_overlay(frame: &mut Frame<'_>, area: Rect) {
    let popup = centered_rect(area, area.width.saturating_sub(6).min(70), 19);
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Color::Cyan))
        .title(Span::styled(
            " Help · [Esc / ?] Close ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ));

    let lines = vec![
        Line::from(Span::styled(
            "Navigation & Filtering",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from("  ↑/↓, j/k, PgUp/PgDn, g/G   Scroll & select rows"),
        Line::from("  Shift+↑/↓, J/K             Extend multi-row selection"),
        Line::from("  Tab, ←/→, h/l              Switch Activity / Servers pane"),
        Line::from("  1-6, f                     Filter (All/HTTP/RPC/Server/Log/Err)"),
        Line::from("  /                          Live text search"),
        Line::from("  Enter                      Event detail / filter by server"),
        Line::from("  y / Ctrl+C                 Copy selected row(s) (Ctrl+C quits if none)"),
        Line::from("  Space / p                  Pause or resume live stream"),
        Line::from("  c                          Clear activity buffer"),
        Line::from("  m                          Toggle TUI mouse capture (off by default)"),
        Line::from("  Esc                        Unwind selection -> search -> server -> filter"),
        Line::from(""),
        Line::from(Span::styled(
            "Commands (press :)",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from("  help · status · servers · clear · stop"),
        Line::from("  user <name> · unban <name> · ban <name>"),
        Line::from("  reset-password <name> <pass> · create-oauth-client <name> <uri>"),
    ];

    frame.render_widget(Paragraph::new(lines).block(block), popup);
}

fn centered_rect(area: Rect, width: u16, height: u16) -> Rect {
    let w = width.min(area.width);
    let h = height.min(area.height);
    let x = area.x + (area.width.saturating_sub(w)) / 2;
    let y = area.y + (area.height.saturating_sub(h)) / 2;
    Rect::new(x, y, w, h)
}
