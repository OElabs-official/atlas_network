# TUI Integration — Learnings

## Architecture Decision (Critical)
- **TWO std::thread**: `#[ntex::main]` MUST NOT be migrated to `#[tokio::main]`
- `#[ntex::main]` creates a `current_thread` SINGLE-THREAD runtime
- `tokio::spawn()` will PANIC inside it (no Handle exposed)
- `ntex::rt::spawn()` = `spawn_local` (same thread) — blocks HTTP workers
- Pattern: ntex server runs in `std::thread::spawn` with `.disable_signals()`
- TUI runs in `#[ntex::main]` thread via `tokio::select!` (NO spawn needed)
- Shared state: `Arc<AppState>` across threads
- Shutdown: `oneshot::channel` from TUI thread → ntex thread

## Dependencies (Confirmed)
- crossterm 0.29.0 with `event-stream` — `EventStream` IS available
- ratatui 0.30.2 with `crossterm_0_29` — compatible (default)
- NO new dependencies needed

## Layout Design
- Top (30%): Title "Atlas-Network Controller"
- Middle (60%): Left = rules_table | Right = devices_table
- Bottom (10%): Status bar

## Gotchas
- Port 1025 = ADMIN_BIND — reserved in add form
- AppState.managed_tasks = HashMap<u16, (oneshot::Sender, ForwardRule)>
- AppState.device_map = HashMap<String, String> (domain -> IP)
- port_service.rs public API MUST NOT change

## API Gotchas (crossterm 0.29 + ratatui 0.30)
- `disable_raw_mode` / `enable_raw_mode` live in `crossterm::terminal`, NOT `crossterm::event`
- `KeyEvent` is the key type (NOT `Key`) — fields: `.code: KeyCode`, `.modifiers: KeyModifiers`
- `Layout`, `Rect`, `Constraint`, `Direction` are in `ratatui::layout`, NOT ratatui root
- `Frame::size()` → DEPRECATED, use `Frame::area()` instead
- `EventStream::next()` requires `use futures_util::stream::StreamExt`
- `Text` constructor removed in ratatui 0.30 — use `Line::from("string")` instead
- `run()` must return `io::Result<()>` (terminal errors propagate through `?`)
- `Paragraph::new()` accepts `&[Line]` (slice of lines) for multi-line content
- `Table::new(rows, constraints)` — constraints control column widths via `Constraint::Max/Min`
- `Row::new(vec![...])` accepts `Vec<impl Into<Cell>>` (strings, Spans, Lines all work)
- `frame.render(widget, area)` does NOT exist in ratatui 0.30.2 — use `frame.render_widget(widget, area)` (with `#[allow(deprecated)]` to suppress warning)
- `AppState.managed_tasks` is `Arc<tokio::sync::Mutex<...>>` — use `try_lock()` in synchronous render loops to avoid blocking the event loop
- `Constraint` is in `ratatui::layout`, same module as `Layout`, `Rect`, `Direction`
- Inside `terminal.draw()` callback, `tokio::sync::RwLock::blocking_read()` is REQUIRED (cannot `.await` in synchronous render)
- `ratatui::widgets::Table::new(rows, [Constraint, Constraint])` — second arg is column width constraints
- `ratatui::widgets::Table::header(Row)` for column headers
- `ratatui::widgets::Cell::from(&str)` for cell content
- `ratatui::widgets::Row::new([Cell, Cell])` for table rows
- `&str.style(Style)` requires `ratatui::style::Styled` trait in scope — `Stylize` alone is NOT enough (crossterm and ratatui both export `Stylize` which can shadow)
- `Span::styled("text", Style::default().fg(Color::...))` is the safest styling pattern — avoids trait ambiguity entirely
- `Clear` widget renders a transparent overlay; place under modal Block for dimming effect
- `Rect::inner(Margin { horizontal, vertical })` for padding inside a widget area
- `ratatui::style::Stylize` provides `.fg()`, `.bg()`, `.add_modifier()` on styled content types
- `RulesTable.render(&self, ...)` and `DevicesTable.render(&self, ...)` are instance methods (not static). Must call via method syntax: `RulesTable.render(...)` — NOT `RulesTable::render(&self, ...)` (associated function syntax will error with "argument #1 missing"). Unit struct values can be used directly as `RulesTable` (Rust auto-refs to `&RulesTable` for `&self` methods).
- `tokio::time::interval` works alongside `EventStream` in `tokio::select!` for auto-refresh tick without spawning separate tasks — just add a separate `_ = refresh_clock.tick() =>` arm
- `ratatui::widgets::Clear` imported from `ratatui::widgets` renders a transparent overlay; use `frame.render_widget(Clear, area)` behind any modal Block to dim the background
- `Rect` centering math: use `area.x + area.width / 4` and `area.y + area.height / 4` (not just `area.width / 4`) because `area.x` and `area.y` may be nonzero for sub-areas
- `managed_tasks.try_lock().map_or(0, |t| t.len())` safely counts rules without blocking; use `saturating_sub(1)` to clamp Down navigation
- Async functions (`add_port_service`, `delete_port_service`) cannot be called from sync `handle_key()` — use a `pending_*: Option<T>` pattern: store the request in handle_key, process it at the top of run()'s loop before the `tokio::select!` with `if let Some(v) = app.pending_*.take() { ... continue; }`
- Status bar auto-dismiss: store `Option<(String, std::time::Instant)>` in App; in render(), compare `instant.elapsed() < Duration::from_secs(3)` to decide whether to show the message or dismiss it
- `handle_key()` priority order: exit keys first, then mode-gated handlers (DeleteConfirm/AddRule), then Browse-mode default keys — ensures modal modes intercept Esc/y/n before they bubble to generic handling
- Form input cycling: `form_cursor` (0=listen_port, 1=host, 2=target_port); Tab/Enter advances cursor, Enter on last field submits, Backspace deletes from current field, Char keys append to current field
- `AddRuleForm::validate()` returns `Option<String>` — None means valid, Some(err) means validation failed with error message
- Modal rendering order matters: render base layout first, then DeleteConfirm/shortcuts/AddRule modals on top (each modal uses `Clear` to wipe the area before drawing itself)
- `std::time::Instant` for measuring elapsed time in App status messages — imported from std, not tokio
- When `run()` needs `state` both for App::new and for pending operations, use `state.clone()` in App::new to avoid move
