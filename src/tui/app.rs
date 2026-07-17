use std::{io, sync::Arc, time::Duration};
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
    text::Line,
    widgets::{Block, Borders, Clear, Paragraph},
};
use tokio::time::interval;

use crate::port_service::AppState;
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
}

impl App {
    pub fn new(state: Arc<AppState>) -> Self {
        Self {
            render_requested: true,
            selected_rule: 0,
            mode: Mode::Browse,
            state,
            shortcuts_shown: false,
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
        #[allow(deprecated)]
        frame.render_widget(title, chunks[0]);

        // Main area: horizontal split [left | right]
        let main_chunks = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([
                Constraint::Percentage(50),
                Constraint::Percentage(50),
            ])
            .split(chunks[1]);

        // Render rules table (left)
        RulesTable.render(&self.state, self.selected_rule, frame, main_chunks[0]);

        // Render devices table (right)
        DevicesTable.render(&self.state, frame, main_chunks[1]);

        // Status bar
        #[allow(deprecated)]
        let status = Paragraph::new(Line::from("a: Add rule  |  ?/Help: Shortcuts  |  q: Quit"))
            .style(Style::default().fg(Color::White).bg(Color::DarkGray))
            .block(Block::default().borders(Borders::ALL));
        #[allow(deprecated)]
        frame.render_widget(status, chunks[2]);

        // Shortcuts overlay (shown when ? pressed)
        if self.shortcuts_shown {
            self.render_shortcuts(frame, area);
        }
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

/// Run the TUI loop.
///
/// Blocks the `#[ntex::main]` thread until the user exits (q or Ctrl+C).
/// After return, the caller signals the ntex server thread to shut down.
pub async fn run(state: Arc<AppState>) -> io::Result<()> {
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

    let mut app = App::new(state);
    let mut reader = EventStream::new();
    let mut tick = interval(Duration::from_millis(125)); // ~8fps
    let mut refresh_clock = interval(Duration::from_millis(500)); // auto-refresh every 500ms

    loop {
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
