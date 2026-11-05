use std::{io, sync::Arc, time::{Duration, Instant}};
use crossterm::{
    cursor,
    event::{Event, EventStream, KeyCode, KeyEvent, KeyModifiers},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use futures_util::stream::StreamExt;
use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, Paragraph},
};
use tokio::time::interval;

use crate::html_fetch;
use crate::port_service::AppState;
use crate::tui::components::add_rule_form::AddRuleForm;
use crate::tui::components::devices_table::DevicesTable;
use crate::tui::components::rules_table::RulesTable;

const FETCH_UAS: [&str; 2] = [
    html_fetch::CHROME_UA,
    html_fetch::FIREFOX_UA,
];

/// Top-level tab navigation.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Tab {
    Overview,
    Gateway,
    HtmlTools,
}

/// Application display modes.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Mode {
    Browse,
    AddRule,
    DeleteConfirm,
    HtmlInput,
    HtmlLoading,
}

/// Application state.
pub struct App {
    pub render_requested: bool,
    pub selected_rule: usize,
    pub active_tab: Tab,
    pub mode: Mode,
    pub state: Arc<AppState>,
    pub shortcuts_shown: bool,
    pub pending_delete: Option<u16>,
    pub pending_add: Option<(u16, String)>,
    pub status_message: Option<(String, Instant)>,
    pub form_listen_port: String,
    pub form_host: String,
    pub form_target_port: String,
    pub form_cursor: usize,
    pub form_error: Option<String>,

    // HTML Tools tab fields
    pub html_fetch_url: String,
    pub html_fetch_cookies: String,
    pub html_fetch_ua_index: usize,
    pub html_fetch_cursor: usize,
    pub html_fetch_html: String,
    pub html_fetch_md: String,
    pub html_fetch_showing_md: bool,
    pub html_fetch_error: Option<String>,
    pub pending_fetch: Option<()>,
}

impl App {
    pub fn new(state: Arc<AppState>) -> Self {
        Self {
            render_requested: true,
            selected_rule: 0,
            active_tab: Tab::Overview,
            mode: Mode::Browse,
            state,
            shortcuts_shown: false,
            pending_delete: None,
            pending_add: None,
            status_message: None,
            form_listen_port: String::new(),
            form_host: String::new(),
            form_target_port: String::new(),
            form_cursor: 0,
            form_error: None,

            // HTML Tools tab fields
            html_fetch_url: String::new(),
            html_fetch_cookies: String::new(),
            html_fetch_ua_index: 0,
            html_fetch_cursor: 0,
            html_fetch_html: String::new(),
            html_fetch_md: String::new(),
            html_fetch_showing_md: false,
            html_fetch_error: None,
            pending_fetch: None,
        }
    }

    pub fn request_render(&mut self) {
        self.render_requested = true;
    }

    pub fn should_draw(&self) -> bool {
        self.render_requested
    }

    pub fn clear_render_request(&mut self) {
        self.render_requested = false;
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> bool {
        if key.code == KeyCode::Char('q')
            || (key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c'))
        {
            return true;
        }

        if self.mode == Mode::DeleteConfirm {
            match key.code {
                KeyCode::Enter | KeyCode::Char('y') => {
                    if let Ok(tasks) = self.state.managed_tasks.try_lock() {
                        let mut ports: Vec<u16> = tasks.keys().copied().collect();
                        ports.sort();
                        if let Some(&port) = ports.get(self.selected_rule) {
                            self.pending_delete = Some(port);
                            self.mode = Mode::Browse;
                            return true;
                        }
                    }
                    self.mode = Mode::Browse;
                }
                KeyCode::Esc | KeyCode::Char('n') => {
                    self.mode = Mode::Browse;
                }
                _ => return false,
            }
            return true;
        }

        if self.mode == Mode::AddRule {
            match key.code {
                KeyCode::Esc => {
                    self.mode = Mode::Browse;
                    self.form_error = None;
                    return true;
                }
                KeyCode::Backspace => {
                    match self.form_cursor {
                        0 => { let _ = self.form_listen_port.pop(); }
                        1 => { let _ = self.form_host.pop(); }
                        2 => { let _ = self.form_target_port.pop(); }
                        _ => {}
                    }
                    return true;
                }
                KeyCode::Char(c) => {
                    match self.form_cursor {
                        0 => self.form_listen_port.push(c),
                        1 => self.form_host.push(c),
                        2 => self.form_target_port.push(c),
                        _ => {}
                    }
                    return true;
                }
                KeyCode::Tab | KeyCode::Enter => {
                    if self.form_cursor < 2 {
                        self.form_cursor += 1;
                    } else {
                        self.try_submit_form();
                    }
                    return true;
                }
                _ => return false,
            }
        }

        if self.mode == Mode::HtmlLoading {
            match key.code {
                KeyCode::Esc | KeyCode::Char('q') => {
                    self.mode = Mode::HtmlInput;
                    self.pending_fetch = None;
                    return true;
                }
                _ => return false,
            }
        }

        if self.mode == Mode::HtmlInput {
            match key.code {
                KeyCode::Esc => {
                    self.html_fetch_error = None;
                    return true;
                }
                KeyCode::Backspace => {
                    match self.html_fetch_cursor {
                        0 => { let _ = self.html_fetch_url.pop(); }
                        1 => { let _ = self.html_fetch_cookies.pop(); }
                        _ => {}
                    }
                    return true;
                }
                KeyCode::Tab => {
                    if self.html_fetch_cursor < 2 {
                        self.html_fetch_cursor += 1;
                    } else {
                        self.html_fetch_cursor = 0;
                    }
                    return true;
                }
                KeyCode::Up | KeyCode::Down => {
                    if self.html_fetch_cursor == 2 {
                        if key.code == KeyCode::Up {
                            self.html_fetch_ua_index = self.html_fetch_ua_index.saturating_sub(1);
                        } else {
                            if self.html_fetch_ua_index < FETCH_UAS.len() - 1 {
                                self.html_fetch_ua_index += 1;
                            }
                        }
                    }
                    return true;
                }
                KeyCode::Enter | KeyCode::Char('\n') => {
                    if self.html_fetch_cursor == 2 {
                        self.mode = Mode::HtmlLoading;
                        self.html_fetch_error = None;
                        self.pending_fetch = Some(());
                    } else {
                        self.html_fetch_cursor += 1;
                    }
                    return true;
                }
                KeyCode::Char('x') => {
                    if !self.html_fetch_html.is_empty() {
                        if self.html_fetch_showing_md {
                            self.html_fetch_showing_md = false;
                        } else if let Ok(md) = html_fetch::html_to_md(&self.html_fetch_html) {
                            self.html_fetch_md = md;
                            self.html_fetch_showing_md = true;
                        }
                        return true;
                    }
                    return false;
                }
                KeyCode::Char(c) => {
                    if self.html_fetch_cursor != 2 {
                        match self.html_fetch_cursor {
                            0 => self.html_fetch_url.push(c),
                            1 => self.html_fetch_cookies.push(c),
                            _ => {}
                        }
                    }
                    return true;
                }
                _ => return false,
            }
        }

        if key.modifiers.contains(KeyModifiers::ALT) {
            match key.code {
                KeyCode::Left => {
                    self.active_tab = match self.active_tab {
                        Tab::Overview => Tab::HtmlTools,
                        Tab::Gateway => Tab::Overview,
                        Tab::HtmlTools => Tab::Gateway,
                    };
                    if self.active_tab != Tab::HtmlTools {
                        self.mode = Mode::Browse;
                    } else if self.mode != Mode::HtmlLoading {
                        self.mode = Mode::HtmlInput;
                    }
                    return true;
                }
                KeyCode::Right => {
                    self.active_tab = match self.active_tab {
                        Tab::Overview => Tab::Gateway,
                        Tab::Gateway => Tab::HtmlTools,
                        Tab::HtmlTools => Tab::Overview,
                    };
                    if self.active_tab != Tab::HtmlTools {
                        self.mode = Mode::Browse;
                    } else if self.mode != Mode::HtmlLoading {
                        self.mode = Mode::HtmlInput;
                    }
                    return true;
                }
                _ => {}
            }
        }

        match key.code {
            KeyCode::Char('1') => {
                if self.active_tab != Tab::Overview {
                    self.active_tab = Tab::Overview;
                    self.mode = Mode::Browse;
                }
                return true;
            }
            KeyCode::Char('2') => {
                if self.active_tab != Tab::Gateway {
                    self.active_tab = Tab::Gateway;
                    self.mode = Mode::Browse;
                }
                return true;
            }
            KeyCode::Char('3') => {
                if self.active_tab != Tab::HtmlTools {
                    self.active_tab = Tab::HtmlTools;
                    if self.mode != Mode::HtmlLoading {
                        self.mode = Mode::HtmlInput;
                    }
                }
                return true;
            }
            _ => {}
        }

        match key.code {
            KeyCode::Char('a') if self.active_tab == Tab::Overview => {
                self.form_listen_port.clear();
                self.form_host.clear();
                self.form_target_port.clear();
                self.form_cursor = 0;
                self.form_error = None;
                self.mode = Mode::AddRule;
                return true;
            }
            KeyCode::Char('?') => {
                self.shortcuts_shown = !self.shortcuts_shown;
                return true;
            }
            KeyCode::Up => {
                if self.selected_rule > 0 {
                    self.selected_rule -= 1;
                }
                return true;
            }
            KeyCode::Down => {
                let count = self.state.managed_tasks.try_lock()
                    .map_or(0, |t| t.len());
                if self.selected_rule < count.saturating_sub(1) && count > 0 {
                    self.selected_rule += 1;
                }
                return true;
            }
            KeyCode::Char('x') | KeyCode::Delete if self.active_tab == Tab::Overview => {
                self.mode = Mode::DeleteConfirm;
                return true;
            }
            _ => {}
        }
        false
    }

    fn try_submit_form(&mut self) {
        self.form_error = None;

        let lp: Result<u16, _> = self.form_listen_port.parse();
        let tp: Result<u16, _> = self.form_target_port.parse();

        match (lp, tp) {
            (Ok(l), Ok(t)) => {
                match AddRuleForm::validate(l, &self.form_host, t) {
                    Some(err) => self.form_error = Some(err),
                    None => {
                        let target = format!("{}:{}", self.form_host, t);
                        self.pending_add = Some((l, target));
                        self.mode = Mode::Browse;
                    }
                }
            }
            _ => {
                self.form_error = Some("Invalid port number".to_string());
            }
        }
    }

    fn render_tab_bar(&self, frame: &mut Frame, area: Rect) {
        let tabs = [
            (" Overview ", Tab::Overview),
            (" AI Gateway ", Tab::Gateway),
            (" HTML Tools ", Tab::HtmlTools),
        ];
        let spans: Vec<Span> = tabs.iter().map(|(label, tab_id)| {
            let active = self.active_tab == *tab_id;
            let style = Style::default()
                .fg(if active { Color::Cyan } else { Color::White });
            let style = if active {
                style.add_modifier(Modifier::BOLD)
            } else {
                style
            };
            Span::styled(label.to_string(), style)
        }).collect();

        let joined = vec![
            Span::raw(" "),
            spans[0].clone(),
            Span::raw("  |  "),
            spans[1].clone(),
            Span::raw("  |  "),
            spans[2].clone(),
            Span::raw(" "),
        ];

        let para = Paragraph::new(Line::from(joined))
            .style(Style::default().bg(Color::DarkGray));
        #[allow(deprecated)]
        frame.render_widget(para, area);
    }

    fn render_gateway_placeholder(&self, frame: &mut Frame, area: Rect) {
        let text = vec![
            Line::from(""),
            Line::from(Span::styled(" AI Gateway ", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))),
            Line::from(""),
            Line::from(Span::styled(" 待实现 ", Style::default().fg(Color::Gray))),
            Line::from(""),
            Line::from(Span::styled("This feature is coming soon.", Style::default().fg(Color::DarkGray))),
        ];
        let para = Paragraph::new(text)
            .block(Block::default().borders(Borders::ALL).title(" AI Gateway "));
        #[allow(deprecated)]
        frame.render_widget(para, area);
    }

    pub fn render(&mut self, frame: &mut Frame, _area: Rect) {
        let farea = frame.area();

        // If on HtmlTools tab and in input/loading mode, fullscreen HTML tools (no tab bar)
        if self.active_tab == Tab::HtmlTools && (self.mode == Mode::HtmlInput || self.mode == Mode::HtmlLoading) {
            // Render status bar at bottom
            let status_chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Percentage(90),
                    Constraint::Percentage(10),
                ])
                .split(farea);
            // Render HTML tools in upper portion
            self.render_html_tools(frame, status_chunks[0]);

            let status_text = match &self.status_message {
                Some((msg, instant)) => {
                    if instant.elapsed() < Duration::from_secs(3) {
                        msg.clone()
                    } else {
                        self.status_message = None;
                        self.render_status_hint().to_string()
                    }
                }
                None => self.render_status_hint().to_string(),
            };
            let status = Paragraph::new(Line::from(status_text))
                .style(Style::default().fg(Color::White).bg(Color::DarkGray))
                .block(Block::default().borders(Borders::ALL));
            #[allow(deprecated)]
            frame.render_widget(status, status_chunks[1]);
            return;
        }

        // Standard layout: tab bar | header | content | status
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1),   // Tab bar
                Constraint::Percentage(29),  // Title
                Constraint::Percentage(59),  // Main content
                Constraint::Percentage(10),  // Status
            ])
            .split(farea);

        // 1. Tab bar (top)
        self.render_tab_bar(frame, chunks[0]);

        // 2. Title (app name)
        let title = Paragraph::new(Line::from("Atlas-Network Controller v2.0"))
            .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))
            .block(Block::default().borders(Borders::ALL));
        #[allow(deprecated)]
        frame.render_widget(title, chunks[1]);

        // 3. Content area (tab-dependent)
        if self.active_tab == Tab::Overview {
            let main_chunks = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([
                    Constraint::Percentage(50),
                    Constraint::Percentage(50),
                ])
                .split(chunks[2]);

            RulesTable.render(&self.state, self.selected_rule, frame, main_chunks[0]);
            DevicesTable.render(&self.state, frame, main_chunks[1]);
        } else if self.active_tab == Tab::Gateway {
            self.render_gateway_placeholder(frame, chunks[2]);
        } else if self.active_tab == Tab::HtmlTools {
            // HtmlTools tab in Browse mode: show HTML tools form
            self.render_html_tools(frame, chunks[1].union(chunks[2]));
        }

        // 4. Status bar (bottom)
        let status_text = match &self.status_message {
            Some((msg, instant)) => {
                if instant.elapsed() < Duration::from_secs(3) {
                    msg.clone()
                } else {
                    self.status_message = None;
                    self.render_status_hint().to_string()
                }
            }
            None => self.render_status_hint().to_string(),
        };

        let status = Paragraph::new(Line::from(status_text))
            .style(Style::default().fg(Color::White).bg(Color::DarkGray))
            .block(Block::default().borders(Borders::ALL));
        #[allow(deprecated)]
        frame.render_widget(status, chunks[3]);

        // Overlays: DeleteConfirm, shortcuts, AddRule (always render on top when active)
        if self.mode == Mode::DeleteConfirm {
            self.render_delete_confirm(frame, farea);
        }

        if self.shortcuts_shown {
            self.render_shortcuts(frame, farea);
        }

        if self.mode == Mode::AddRule {
            AddRuleForm.render(
                frame,
                farea,
                self.form_error.as_deref(),
                &self.form_listen_port,
                &self.form_host,
                &self.form_target_port,
                self.form_cursor,
            );
        }
    }

    fn render_status_hint(&self) -> &str {
        match self.mode {
            Mode::Browse => "1: Overview | 2: Gateway | 3: HTML | Alt+←/→: Tab | a: Add | x: Del | ?: Help | q: Quit",
            Mode::AddRule => "Tab/Enter: Next field  |  Esc: Cancel",
            Mode::DeleteConfirm => "Delete this rule?  (y/Enter: Yes  |  n/Esc: Cancel)",
            Mode::HtmlInput => "Tab: Next field  |  Enter: Next/Fetch  |  x: Toggle HTML/MD  |  ?: Shortcuts  |  q: Quit",
            Mode::HtmlLoading => "Fetching... (Esc: Cancel)",
        }
    }

    fn render_delete_confirm(&self, frame: &mut Frame, area: Rect) {
        frame.render_widget(Clear, area);
        let modal_area = Rect {
            x: area.x + area.width / 4,
            y: area.y + area.height / 3,
            width: area.width / 2,
            height: 2,
        };
        let lines = vec![
            Line::from(Span::styled("Delete this rule?", Style::default().add_modifier(Modifier::BOLD))),
            Line::from("  (y/Enter: Yes  |  n/Esc: Cancel)  "),
        ];
        let block = Block::default().borders(Borders::ALL).title(" Confirm ");
        let para = Paragraph::new(lines).block(block);
        #[allow(deprecated)]
        frame.render_widget(para, modal_area);
    }

    fn render_shortcuts(&self, frame: &mut Frame, area: Rect) {
        frame.render_widget(Clear, area);
        let modal_area = Rect {
            x: area.x + area.width / 4,
            y: area.y + area.height / 4,
            width: area.width / 2,
            height: area.height / 2,
        };
        let text = vec![
            Line::from("Shortcuts"),
            Line::from(""),
            Line::from("  a      Add forwarding rule"),
            Line::from("  Up/Dn  Select rule"),
            Line::from("  x/Del  Delete selected rule"),
            Line::from("  ?      Show/hide this help"),
            Line::from("  q/Ctrl+C  Quit"),
        ];
        let block = Block::default().borders(Borders::ALL).title(" Help ");
        let para = Paragraph::new(text).block(block);
        #[allow(deprecated)]
        frame.render_widget(para, modal_area);
    }

    fn render_html_tools(&mut self, frame: &mut Frame, area: Rect) {
        frame.render_widget(Clear, area);
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(2),
                Constraint::Length(2),
                Constraint::Length(2),
                Constraint::Min(1),
            ])
            .split(area);

        let current_ua = FETCH_UAS[self.html_fetch_ua_index.min(FETCH_UAS.len() - 1)];

        let cursor_prefix = if self.html_fetch_cursor == 0 { ">" } else { " " };
        let url_text = format!("{} URL: {}", cursor_prefix, self.html_fetch_url);
        let url_block = if self.mode == Mode::HtmlInput {
            Block::default().borders(Borders::ALL).title(" HTML Tools (URL) ")
        } else {
            Block::default().borders(Borders::ALL).title(" HTML Tools (Fetching...) ")
        };
        let url_para = Paragraph::new(Line::from(url_text))
            .style(Style::default().fg(if self.html_fetch_cursor == 0 { Color::Yellow } else { Color::White }))
            .block(url_block);
        #[allow(deprecated)]
        frame.render_widget(url_para, chunks[0]);

        let cursor_prefix = if self.html_fetch_cursor == 1 { ">" } else { " " };
        let cookie_text = format!("{} Cookies: {}", cursor_prefix, self.html_fetch_cookies);
        let cookie_block = Block::default().borders(Borders::ALL).title(" Cookie ");
        let cookie_para = Paragraph::new(Line::from(cookie_text))
            .style(Style::default().fg(if self.html_fetch_cursor == 1 { Color::Yellow } else { Color::White }))
            .block(cookie_block);
        #[allow(deprecated)]
        frame.render_widget(cookie_para, chunks[1]);

        let cursor_prefix = if self.html_fetch_cursor == 2 { ">" } else { " " };
        let ua_text = format!("{} UA: {} ({})", cursor_prefix, current_ua, if self.html_fetch_cursor == 2 { "Up/Down to cycle" } else { "" });
        let ua_block = Block::default().borders(Borders::ALL).title(" User-Agent ");
        let ua_para = Paragraph::new(Line::from(ua_text))
            .style(Style::default().fg(if self.html_fetch_cursor == 2 { Color::Yellow } else { Color::White }))
            .block(ua_block);
        #[allow(deprecated)]
        frame.render_widget(ua_para, chunks[2]);

        let content_text = if self.mode == Mode::HtmlLoading {
            "Fetching... (press Esc to cancel)".to_string()
        } else if let Some(ref err) = self.html_fetch_error {
            format!("Error: {}", err)
        } else if self.html_fetch_showing_md {
            self.html_fetch_md.clone()
        } else if !self.html_fetch_html.is_empty() {
            self.html_fetch_html.clone()
        } else {
            "Output will appear here. Press Tab to navigate, Enter to advance/fetch.".to_string()
        };
        let output_title = if self.html_fetch_showing_md { " Markdown Output " } else { " HTML Output " };
        let output_block = Block::default().borders(Borders::ALL).title(output_title);
        let output_para = Paragraph::new(Line::from(content_text))
            .style(Style::default().fg(if self.mode == Mode::HtmlLoading { Color::Yellow } else { Color::White }))
            .block(output_block);
        #[allow(deprecated)]
        frame.render_widget(output_para, chunks[3]);
    }
}

pub async fn run(state: Arc<AppState>) -> io::Result<()> {
    let original = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen, cursor::Show);
        original(info);
    }));

    enable_raw_mode()?;
    execute!(io::stdout(), EnterAlternateScreen, cursor::Hide)?;
    let backend = ratatui::backend::CrosstermBackend::new(io::stdout());
    let mut terminal = ratatui::Terminal::new(backend)?;

    let mut app = App::new(state.clone());
    let mut reader = EventStream::new();
    let mut tick = interval(Duration::from_millis(125));
    let mut refresh_clock = interval(Duration::from_millis(500));

    loop {
        if let Some(port) = app.pending_delete.take() {
            let result = crate::port_service::delete_port_service(port, app.state.clone()).await;
            app.status_message = Some((result.trim().to_string(), Instant::now()));
            app.request_render();
            continue;
        }
        if let Some((port, target)) = app.pending_add.take() {
            let result = crate::port_service::add_port_service(port, target, app.state.clone()).await;
            app.status_message = Some((result.trim().to_string(), Instant::now()));
            app.form_listen_port.clear();
            app.form_host.clear();
            app.form_target_port.clear();
            app.form_cursor = 0;
            app.form_error = None;
            app.request_render();
            continue;
        }

        if app.pending_fetch.take().is_some() {
            let url = app.html_fetch_url.clone();
            let cookies = html_fetch::parse_cookies(&app.html_fetch_cookies);
            let ua = FETCH_UAS[app.html_fetch_ua_index.min(FETCH_UAS.len() - 1)];

            match html_fetch::normalize_url(&url) {
                Ok(normalized) => {
                    let fetch_url = normalized.clone();
                    let fetch_cookies = cookies.clone();
                    let fetch_ua = ua.to_string();
                    let fetch_handle = tokio::spawn(async move {
                        html_fetch::fetch(&fetch_url, fetch_cookies.as_deref(), &fetch_ua).await
                    });

                    tokio::select! {
                        result = fetch_handle => {
                            match result {
                                Ok(Ok((status, body))) if status >= 200 && status < 300 => {
                                    app.html_fetch_html = body;
                                    if let Ok(md) = html_fetch::html_to_md(&app.html_fetch_html) {
                                        app.html_fetch_md = md;
                                    }
                                    if let Some(domain) = html_fetch::extract_domain(&normalized) {
                                        let _ = html_fetch::save_to_cache(&domain, &app.html_fetch_html).await;
                                        if !app.html_fetch_md.is_empty() {
                                            let _ = html_fetch::save_md_to_cache(&domain, &app.html_fetch_md).await;
                                        }
                                    }
                                }
                                Ok(Ok((status, _))) => {
                                    app.html_fetch_error = Some(format!("HTTP {} — content not saved", status));
                                }
                                Ok(Err(e)) => {
                                    app.html_fetch_error = Some(format!("Fetch failed: {}", e));
                                }
                                Err(_) => {}
                            }
                        }
                        maybe_event = reader.next() => {
                            if let Some(Ok(Event::Key(key))) = maybe_event {
                                if key.code == KeyCode::Esc {
                                    app.html_fetch_error = Some("Cancelled".to_string());
                                }
                            }
                        }
                    }
                }
                Err(e) => {
                    app.html_fetch_error = Some(e);
                }
            }

            app.mode = if app.active_tab == Tab::HtmlTools {
                Mode::HtmlInput
            } else {
                Mode::Browse
            };
            app.request_render();
            continue;
        }

        tokio::select! {
            _ = tick.tick() => {
                if app.should_draw() {
                    terminal.draw(|f| app.render(f, f.area()))?;
                    app.clear_render_request();
                }
            }
            _ = refresh_clock.tick() => {
                app.request_render();
            }
            maybe_event = reader.next() => {
                match maybe_event {
                    Some(Ok(Event::Key(key))) => {
                        if key.code == KeyCode::Char('q')
                            || (key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c')) {
                            break;
                        }
                        let handled = app.handle_key(key);
                        if handled {
                            app.request_render();
                        }
                    }
                    Some(Ok(Event::Resize(_, _))) => app.request_render(),
                    _ => {}
                }
            }
        }
    }

    disable_raw_mode()?;
    execute!(io::stdout(), LeaveAlternateScreen, cursor::Show)?;
    Ok(())
}
