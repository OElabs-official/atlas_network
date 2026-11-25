# TUI Integration Architecture & Methods

> Date: 2026-07-17
> Module: `src/tui/`

---

## 一、项目概览

| Name | Description |
|------|-------------|
| **atlas_network** | Rust port-forwarding controller with TUI |
| **Target** | TUI + Web API coexistence |
| **Runtime** | `#[ntex::main]` + `std::thread` |
| **Dependencies** | `crossterm 0.29`, `ratatui 0.30.2` |

---

## 二、架构设计

```
┌─────────────────────────────────────────────────────────────────────┐
│                          main() (#[ntex::main])                     │
│                                                                     │
│  ┌────────────────────────┐         ┌──────────────────────────┐   │
│  │  ntex std::thread       │         │  TUI main thread         │   │
│  │  - disable_signals()    │         │  - tokio::select! loop   │   │
│  │  - 8 workers            │         │  - EventStream + tick    │   │
│  │  - graceful shutdown    │         │  - keyboard events       │   │
│  └────────────────────────┘         └──────────────────────────┘   │
│                ↕ Arc<AppState>                                      │
│                                                                     │
│  managed_tasks: Arc<Mutex<HashMap<u16, (ShutdownTx, ForwardRule)>>>│
│  device_map:   Arc<RwLock<HashMap<String, String>>> (domain→IP)   │
└─────────────────────────────────────────────────────────────────────┘
```

### 线程分离原理

`#[ntex::main]` creates a **single-threaded** `tokio current_thread` runtime. Calling `tokio::spawn()` inside it will panic because no `Handle` is exposed.

| Approach | Outcome |
|----------|---------|
| `#[tokio::main]` | PANIC (Handle not available) |
| `ntex::rt::spawn()` | BLOCKS HTTP workers (same thread) |
| `std::thread::spawn` | OK (independent thread) |

---

## 三、核心文件与方法

### `src/main.rs`

| Method | Description |
|--------|-------------|
| `build_server(state: Arc<AppState>) → Server` | Build the ntex server (called inside server thread) |
| `#[ntex::main] async fn main()` | Main entry: init state → spawn server thread → run TUI → shutdown |

**流程:**
1. Initialize `AppState` (managed_tasks, device_map)
2. Load static forward rules from YAML
3. Spawn ntex server in `std::thread::spawn`
4. Run TUI in main thread
5. Signal server to shut down via oneshot channel

### `src/tui/app.rs` (391 lines)

| Method | Type | Description |
|--------|------|-------------|
| `App::new(state: Arc<AppState>) → Self` | fn | Create App with shared state |
| `App::request_render(&mut self)` | fn | Set `render_requested = true` |
| `App::should_draw(&self) → bool` | fn | Returns `render_requested` |
| `App::clear_render_request(&mut self)` | fn | Set `render_requested = false` |
| `App::handle_key(&mut self, key: KeyEvent) → bool` | fn | Process all keyboard input |
| `App::render(&mut self, frame: &mut Frame, area: Rect)` | fn | Render the 3-layer layout |
| `App::try_submit_form(&mut self)` | fn | Validate and queue rule addition |
| `App::render_shortcuts(&self, frame: &mut Frame, area: Rect)` | fn | Help overlay |
| `App::render_delete_confirm(&self, frame: &mut Frame, area: Rect)` | fn | Delete confirmation modal |
| `App::render_status_hint(&self) → &str` | fn | Status bar text based on mode |
| `pub async fn run(state: Arc<AppState>) → io::Result<()>` | fn | TUI main loop with event handling |

### `src/tui/components/rules_table.rs` (91 lines)

| Method | Description |
|--------|-------------|
| `pub fn render(&self, state, selected, frame, area)` | Render forwarding rules table |
| `fn truncate(s: &str, max: usize) → String` | Truncate target strings |

**渲染流程:**
1. `try_lock()` managed_tasks to get rules
2. Sort by port, build rows with port/target/status columns
3. Highlight selected row with `Modifier::REVERSED`
4. Empty state: "No forwarding rules" / "Press 'a' to add"

### `src/tui/components/devices_table.rs` (53 lines)

| Method | Description |
|--------|-------------|
| `pub fn render(&self, state, frame, area)` | Render device mappings table |

**渲染流程:**
1. `try_read()` device_map (CRITICAL: never block)
2. Sort by domain name, build rows: domain → mapped IP
3. Empty state: "No device mappings"

### `src/tui/components/add_rule_form.rs` (143 lines)

| Method | Description |
|--------|-------------|
| `pub fn validate(listen_port: u16, host: &str, target_port: u16) → Option<String>` | Validate form input |
| `pub fn render(&self, frame, area, error, listen_port, host, target_port, cursor)` | Render modal form with live values |

**验证规则:**
- Port 1025 reserved → "Port 1025 is reserved (admin API)"
- Port 0 or >65535 → "Port must be 1-65535"  
- Empty/whitespace host → "Host cannot be empty"

---

## 四、异步操作 Pending 模式

`add_port_service` / `delete_port_service` are **async**, but `handle_key()` is **sync**. Solution: queue operations and process in `run()` before `tokio::select!`.

```rust
pub struct App {
    pub pending_delete: Option<u16>,        // Port to delete
    pub pending_add: Option<(u16, String)>,  // (listen_port, target)
}
```

| Flow | How |
|------|-----|
| Delete | `handle_key` → `pending_delete = Some(port)` → `run()` loop checks → `delete_port_service(port)` |
| Add | `handle_key` → `try_submit_form()` → `pending_add = Some(...)` → `run()` loop checks → `add_port_service(...)` |

---

## 五、运行时 Panic 修复

### 问题
`blocking_read()` on single-thread ntex runtime panics:
```
thread 'main' panicked at src/tui/components/devices_table.rs:16:36:
Cannot block the current thread from within a runtime. This happens because a function attempted to block the current thread while the thread is being used to drive asynchronous tasks.
```

### 修复

| Before | After |
|--------|-------|
| `let map = state.device_map.blocking_read();` | `let map = match state.device_map.try_read() { Ok(guard) => guard, ... }` |
| Blocks the thread that drives async tasks → panic | Non-blocking: render empty state if lock unavailable |

### 验证
- `cargo build --release` exit 0 ✅
- All 9 tests pass ✅
- No `blocking_*` calls in TUI code ✅

---

## 六、键盘快捷键

| Key | Mode | Action |
|-----|------|--------|
| `A` | Browse | Open add rule form |
| `x`/`Del` | Browse | Enter delete confirmation |
| `y`/`Enter` | DeleteConfirm | Confirm delete |
| `n`/`Esc` | DeleteConfirm | Cancel delete |
| `↑`/`↓` | Browse | Navigate rules |
| `?` | Any | Toggle shortcuts overlay |
| `q`/`Ctrl+C` | Any | Exit app |
| `Tab`/`Enter` | AddRule | Cycle form fields / submit |
| `Backspace` | AddRule | Delete char in current field |
| `Esc` | AddRule | Cancel form |

---

## 七、数据流

```
┌─────────────────────────────────────────────────────────────────────┐
│                     Data Flow Architecture                           │
│                                                                      │
│  ┌─────────┐         ┌─────────┐         ┌────────────────────┐    │
│  │  rules_table.rs  │         │  devices_table.rs           │    │
│  │                  │         │                             │    │
│  │ try_lock()       │         │  try_read()                │    │
│  │ managed_tasks → rules Vec │         │ device_map → Entries│    │
│  └──────────────────┘         └────────────────────────────┘    │
│          ↕                                    ↕                    │
│                                                                      │
│  ┌──────────────────────────────────────────────────────┐           │
│  │                  Arc<AppState>                       │           │
│  │                                                      │           │
│  │  managed_tasks: HashMap<u16, (ShutdownTx, Rule)>     │           │
│  │  device_map:     HashMap<domain, ip>                 │           │
│  └──────────────────────────────────────────────────────┘           │
│                                                                      │
│       ┌──────────────────┐           ┌─────────────────────┐        │
│       │  port_service.rs  │           │  web_api.rs         │        │
│       │                  │           │                     │        │
│       │ add_port_service  │           │ /api/list           │        │
│       │ delete_port_service│          │ /api/add/:p/:h/:tp  │        │
│       │ view_rules        │           │ /api/delete/:p       │        │
│       └──────────────────┘           └─────────────────────┘        │
└─────────────────────────────────────────────────────────────────────┘
```

---

## 八、技术细节

### Dependencies

| Name | Version | Purpose |
|------|---------|---------|
| `ntex` | 3.10.1 | Web framework (with tokio feature) |
| `crossterm` | 0.29.0 | Terminal control + EventStream |
| `ratatui` | 0.30.2 | Terminal UI widget library |
| `tokio` | 1.53.0 | Async runtime + sync primitives |

### ratatui 0.30.2 API

| Pattern | Note |
|---------|------|
| `Paragraph::new(vec![Line::from(...)])` | Multi-line text |
| `Table::new(rows, [Constraint::...])` | Table widget |
| `Modifier::REVERSED` | Row highlighting |
| `frame.render_widget(widget, area)` | Deprecated but used with `#[allow(deprecated)]` |
| `Clear` widget | Overlay background |
| `Rect::inner(Margin)` | Widget padding |
| `Span::styled("text", Style)` | Styled text |

### crossterm 0.29 + ratatui 0.30.2 API

`crossterm::event::EventStream` requires `futures_util::stream::StreamExt`.

---

## 九、单线程运行时安全约束

### 禁止的操作
- `blocking_read()` / `blocking_lock()` / `blocking_acquire()`
- `lock()` / `read()` / `write()` without `try_` prefix

### 允许的操作
- `try_lock()` / `try_read()` / `try_write()`
- Non-blocking fallback when lock unavailable (render empty state)

---

## 十、状态栏

| Mode | Status Text |
|------|-------------|
| Browse | `a: Add rule | x/Del: Delete | ?/Help: Shortcuts | q: Quit` |
| AddRule | `Tab/Enter: Next field | Esc: Cancel` |
| DeleteConfirm | `Delete this rule? (y/Enter: Yes | n/Esc: Cancel)` |
| Operation Result | Message shown for 3 seconds then auto-dismiss |

---

## 十一、测试覆盖

| Test File | Count |
|-----------|-------|
| `add_rule_form` | 4 (port_1025, port_0, empty_host, valid) |
| `port_service` | 5 (add_delete, nonexistent, json, dyn_rules) |
| **Total** | **9** |

---

## 十二、文件清单

| File | Lines | Purpose |
|------|-------|---------|
| `src/tui/app.rs` | 391 | App state, events, render loop |
| `src/tui/components/rules_table.rs` | 91 | Forwarding rules table |
| `src/tui/components/devices_table.rs` | 53 | Device mappings table |
| `src/tui/components/add_rule_form.rs` | 143 | Modal form + validation |
| `src/tui/mod.rs` | 3 | Module re-export |
| **Total** | **684** | |

---

## Commit History

| Commit | Description |
|--------|-------------|
| `998567e` | fix(tui): replace blocking_read with try_read to avoid single-thread runtime panic |
| `a8cacb5` | chore: clean up welcome.rs artifact + mark plan complete |
| `ca957b8` | test: add port_service unit tests (add/delete/view/dyn rules) |
| `91b8836` | feat(tui): implement keyboard navigation, delete flow, form input |
| `ef790e2` | feat(tui): integrate AppState with auto-refresh and shortcuts overlay |
| `3d5169f` | feat(tui): add rules_table, devices_table, add_rule_form components |
| `a23b9df` | feat(tui): two-std::thread architecture + TUI module skeleton |
