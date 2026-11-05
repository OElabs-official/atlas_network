# oelabs/atlas_network — Project Context Vector

> **Last Updated**: 2026-07-18
> **Purpose**: Drop-in context file for future sessions. Summarizes architecture, stack, patterns, and what's been built so I can continue work without re-reading everything.

---

## What This Project Is

**atlas_network** — A Rust-based network controller with a terminal UI (TUI) and embedded HTTP admin API.

**Core Capabilities**:
- **Port Forwarding**: Add/delete TCP port forwarding rules (local → target)
- **Device Management**: Track and discover network devices with registered services
- **HTML Tools Tab**: Fetch URLs, cache HTML + Markdown, toggle between views
- **Admin API**: REST API on port 1025 for programmatic management

## Tech Stack

| Layer | Technology |
|-------|-----------|
| Language | Rust (edition 2024) |
| TUI Framework | `ratatui 0.30.2` + `crossterm 0.29.0` |
| Async Runtime | `tokio 1.53.0` (full features) |
| HTTP Server | `ntex 3.10.1` (with tokio integration) |
| HTTP Client | `reqwest 0.12` (default-tls / rustls) |
| HTML → MD | `html-to-markdown-rs 3.8.3` |
| Configuration | `directories 6.0.0` → `~/.config/oelabs/atlas_network/` |
| Serialization | `serde 1.0`, `serde_json 1.0`, `serde_yaml 0.9` |
| Logging | `env_logger` + `log` |

## Architecture

```
atlas_network/
├── src/
│   ├── main.rs          ← Entry point (TUI or headless mode)
│   ├── data.rs          ← Config loading (ForwardConfig, SystemInfo)
│   ├── html_fetch.rs    ← URL fetch, cache, HTML→MD (2026-07-18)
│   ├── output.rs        ← TUI output channel (broadcast)
│   ├── port_service.rs  ← Port forwarding state management
│   ├── tools.rs         ← Utility tools API routes
│   ├── web_api.rs       ← Admin API route configuration
│   └── tui/
│       ├── mod.rs       ← TUI module
│       ├── app.rs       ← Main TUI app (Mode, App, handle_key, render, run)
│       └── components/
│           ├── add_rule_form.rs
│           ├── devices_table.rs
│           └── rules_table.rs
├── dist/                ← Static web files served by ntex
├── Cargo.toml
└── Data/                ← YAML config templates
```

### Data Flow

1. **Config Load**: `data::ForwardConfig::load_default()` reads YAML → `ForwardConfig.forwards`
2. **Port Service**: `AppState` holds `managed_tasks` (running forwards) and `device_map` (discovered devices)
3. **TUI ↔ AppState**: `App` holds `Arc<AppState>`, `pending_delete`/`pending_add` trigger async operations in `run()` loop
4. **Output Channel**: `broadcast::Receiver<String>` drains messages to TUI output overlay
5. **Admin API**: ntex HTTP server exposes CRUD endpoints for port services

### Key Patterns

- **Pending Action Pattern**: `handle_key()` sets `pending_*: Option<T>`, the `run()` loop checks `pending_*.take()`, runs async op, `continue`
- **Mode Enum**: `Browse`, `AddRule`, `DeleteConfirm`, `HtmlInput`, `HtmlLoading`
- **Inline App State**: All UI state in `App` struct fields (no component modules for stateful UI)
- **Render**: `render()` uses `Layout::default().constraints(...).split()` for areas
- **Key Handling**: `handle_key()` match on `key.code` → return `true` (handled) / `false` (not handled)

## Completed Work

### Recent: HTML Tools Tab (2026-07-18)
- **What**: Full URL fetch + HTML-to-markdown feature in TUI
- **Files**: `src/html_fetch.rs` (new, 210 lines), `src/tui/app.rs` (+220 lines), `Cargo.toml` (+2 deps)
- **Functionality**:
  - Press `h` to enter HTML Tools mode
  - Tab/Enter navigates: URL → Cookie → UA field
  - Enter on UA field triggers fetch (Chrome/Firefox UA, 15s timeout)
  - Non-blocking fetch with `tokio::spawn` + `tokio::select!` (Esc cancels)
  - 2xx responses saved to `~/.cache/oelabs/atlas_network/html/{domain}.html` + `.md`
  - Press `x` to toggle between HTML and Markdown view
  - 18 unit tests covering domain extraction, URL validation, cookies, cache paths, HTML→MD
- **Git**: `c986ad8..HEAD` (3 commits)

### Previous: TUI Integration (2026-07-17)
- **What**: Initial TUI framework with port forwarding UI
- **Components**: RulesTable, DevicesTable, AddRuleForm
- **Interaction**: Up/Down select, `a` add rule, `x` delete rule, `?` shortcuts

## Known Patterns & Gotchas

- **Termux/Android**: No native-tls; must use `default-tls` (rustls) for reqwest
- **tmux**: Daemonization fails on Termux; use direct pty or expect scripts for testing
- **ratatui**: `Paragraph::new(Line::from(...))` truncates to first line; use `Vec<Line>` for multiline
- **clippy**: Prefers `.contains(range)` over `a >= x && a < y`; warns on `useless format!`

## Next Logical Extensions
1. LLM Gateway tab (currently placeholder)
2. Persistent fetch history
3. Cache viewer / file browser
4. Download manager with progress
