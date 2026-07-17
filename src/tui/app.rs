use std::{io, sync::Arc};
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
    widgets::{Block, Borders, Paragraph},
    style::{Color, Modifier, Style},
    text::Line,
};
use tokio::time::interval;
use std::time::Duration;
use crate::port_service::AppState;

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
}

impl App {
    pub fn new() -> Self {
        Self {
            render_requested: true,
            selected_rule: 0,
            mode: Mode::Browse,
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
        match key.code {
            KeyCode::Char('q')
            | KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                return true;
            }
            KeyCode::Char('a') => {
                self.mode = Mode::AddRule;
                return true;
            }
            _ => {}
        }
        false
    }

    pub fn render(&mut self, frame: &mut Frame, area: Rect) {
        // Outer: vertical [title | main | status]
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Percentage(30),
                Constraint::Percentage(60),
                Constraint::Percentage(10),
            ])
            .split(area);

        // Title block
        let title = Paragraph::new(Line::from("Atlas-Network Controller v2.0"))
            .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))
            .block(Block::default().borders(Borders::ALL).title(" Overview "));
        frame.render_widget(title, chunks[0]);

        // Main area: horizontal split [left | right]
        let main_chunks = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([
                Constraint::Percentage(50),
                Constraint::Percentage(50),
            ])
            .split(chunks[1]);

        let rules_table = Paragraph::new(Line::from("Rules (placeholder)"))
            .block(Block::default().borders(Borders::ALL).title(" Rules "));
        frame.render_widget(rules_table, main_chunks[0]);

        let devices_table = Paragraph::new(Line::from("Devices (placeholder)"))
            .block(Block::default().borders(Borders::ALL).title(" Devices "));
        frame.render_widget(devices_table, main_chunks[1]);

        // Status bar
        let status = Paragraph::new(Line::from("Press q to quit · a to add rule"))
            .style(Style::default().fg(Color::White).bg(Color::DarkGray))
            .block(Block::default().borders(Borders::ALL));
        frame.render_widget(status, chunks[2]);
    }
}

/// Run the TUI loop.
///
/// Blocks the `#[ntex::main]` thread until the user exits (q or Ctrl+C).
/// After return, the caller signals the ntex server thread to shut down.
pub async fn run(state: Arc<AppState>) -> io::Result<()> {
    let _ = state; // TUI state not yet wired; consumed later for live data

    // Panic hook for terminal recovery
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

    let mut app = App::new();
    let mut reader = EventStream::new();
    let mut tick = interval(Duration::from_millis(125)); // ~8fps

    loop {
        tokio::select! {
            _ = tick.tick() => {
                if app.should_draw() {
                    terminal.draw(|f| app.render(f, f.area()))?;
                    app.clear_render_request();
                }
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
