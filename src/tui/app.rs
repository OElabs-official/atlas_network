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

use crate::port_service::AppState;
use crate::tui::components::add_rule_form::AddRuleForm;
use crate::tui::components::devices_table::DevicesTable;
use crate::tui::components::rules_table::RulesTable;

/// Application display modes.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Mode {
    Browse,
    AddRule,
    DeleteConfirm,
}

/// Application state.
pub struct App {
    pub render_requested: bool,
    pub selected_rule: usize,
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
}

impl App {
    pub fn new(state: Arc<AppState>) -> Self {
        Self {
            render_requested: true,
            selected_rule: 0,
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

        match key.code {
            KeyCode::Char('a') => {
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
            KeyCode::Char('x') | KeyCode::Delete => {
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

    pub fn render(&mut self, frame: &mut Frame, _area: Rect) {
        let farea = frame.area();
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Percentage(30),
                Constraint::Percentage(60),
                Constraint::Percentage(10),
            ])
            .split(farea);

        let title = Paragraph::new(Line::from("Atlas-Network Controller v2.0"))
            .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))
            .block(Block::default().borders(Borders::ALL).title(" Overview "));
        #[allow(deprecated)]
        frame.render_widget(title, chunks[0]);

        let main_chunks = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([
                Constraint::Percentage(50),
                Constraint::Percentage(50),
            ])
            .split(chunks[1]);

        RulesTable.render(&self.state, self.selected_rule, frame, main_chunks[0]);
        DevicesTable.render(&self.state, frame, main_chunks[1]);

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
        frame.render_widget(status, chunks[2]);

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
            Mode::Browse => "a: Add rule  |  x/Del: Delete  |  ?/Help: Shortcuts  |  q: Quit",
            Mode::AddRule => "Tab/Enter: Next field  |  Esc: Cancel",
            Mode::DeleteConfirm => "Delete this rule?  (y/Enter: Yes  |  n/Esc: Cancel)",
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
