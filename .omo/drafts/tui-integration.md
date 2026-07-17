# Draft: TUI Integration

## Requirements (confirmed)
- TUI 和 Web API 共存（Web 仅提供 API 接口）
- TUI 展示：端口转发列表（状态、目标）、已连接设备列表（IP、域名映射）
- TUI 交互：添加/删除转发规则
- 参考 src/tui/mod.rs 的架构模式（60FPS 渲染、广播通道、按键事件循环）

## Technical Decisions
- ratatui 0.30.2 + crossterm 0.29.0 已存在，无需新增依赖
- src/tui/mod.rs 有大量不属于当前项目的引用：ProjectPath, Config, web::config, Database, GlobIO, App — 需要重写适配
- 现有 Web API 端口 1025（ntex），需与 TUI tokio 循环共存
- TUI 直接操作 AppState（managed_tasks, device_map），不需要经过 HTTP 层

## Project Structure
- `main.rs`: ntex 主入口，AppState 初始化，Web server 在 1025 端口
- `port_service.rs`: add_port_service, delete_port_service, view_rules — 现有 API 满足 TUI 需求
- `web_api.rs`: REST API handlers — TUI 不需要经过这里，直接调 port_service
- `data.rs`: 数据结构 + 配置文件加载

## Decisions (confirmed by user + research)
- **进入方式**: 默认启动即进 TUI，Web API 作为独立 std::thread 运行
- **运行架构**: **两个 `std::thread::spawn`**（ntex 一条线程，TUI 一条线程）— 保留 `#[ntex::main]` 不迁移
  - 原因: `#[ntex::main]` 内部是 `current_thread` **单线程** 运行时，`tokio::spawn()` 会 panic
  - `ntex::rt::spawn()` 本质是 `spawn_local`（同线程），TUI event polling 会 starve HTTP workers
  - `ntex::rt::spawn_blocking()` 本质也是 ntex 的 BlockingPool — 等于自己造一个独立线程
  - ntex issue #701 公认方案 + ntex 自己的 test 也这么用
  - TUI 线程用 `tokio::runtime::Builder::new_current_thread().enable_all().build()` 创建独立运行时
  - 两个线程通过共享 `Arc<AppState>` + `tokio::sync::oneshot` shutdown 信号协调
  - ntex 线程调用 `.disable_signals()`，由 TUI 线程负责 Ctrl+C 处理
- **交互方式**: 按 A 键弹出表单弹窗，依次输入监听端口、目标主机、目标端口
- **测试策略**: cargo test，覆盖核心逻辑

## Metis Findings

### Critical Risks
- ~~ntex runtime swap~~ → **已排除**: 改为 two-std::thread 架构，保留 `#[ntex::main]`
- **crossterm 0.29 API**: 确认 `EventStream` 存在且可用，不需要 `poll_event_async()` fallback
- **Mobile TTY**: Termux 竖屏模式可能 < 40 列宽

### Guardrails (from Metis)
- MUST NOT break existing Web API endpoints
- MUST NOT add new Cargo dependencies
- MUST NOT change `port_service.rs` public API
- MUST NOT persist rules via TUI
- MUST handle non-TTY gracefully (exit 0, no crash)
- MUST reserve port 1025 in add-rule form
- MUST NOT integrate scanning, device discovery, or domain hijacking UI

### QA Scenarios (from Metis)
- QA-1: `curl` /api/list returns valid JSON after TUI integration
- QA-2: Add rule via Web API succeeds
- QA-3: Delete rule via Web API succeeds
- QA-4: `cargo check` passes (no new warnings)
- QA-5: `cargo run < /dev/null` exits gracefully

## Open Questions
- None remaining

## Scope Boundaries
- INCLUDE: TUI 核心界面（转发规则列表、设备映射列表）、添加/删除规则交互、与 Web 共存
- EXCLUDE: 实时日志流、系统资源监控、TUI 中的域名劫持配置
