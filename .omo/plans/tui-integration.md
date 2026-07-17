# TUI Integration — Port Forwarding Controller

## TL;DR

> **Objective**: Add a TUI (terminal UI) as the default frontend for the Atlas Network port forwarding controller, displaying active forwarding rules and device mappings, with add/delete rule capability via form modals. Web API continues running in the background.
>
> **Deliverables**:
> - `main.rs` restructured: two `std::thread` — ntex server thread + TUI main thread (`#[ntex::main]` preserved, no tokio migration)
> - `src/tui/app.rs`: App state, event handling, render loop
> - `src/tui/components/rules_table.rs`: Active forwarding rules table
> - `src/tui/components/devices_table.rs`: Device mapping table
> - `src/tui/components/add_rule_form.rs`: Modal form for adding forwarding rules
> - `src/tui/mod.rs`: Module re-export + public API
>
> **Estimated Effort**: Medium (8 tasks, 3 waves)
> **Parallel Execution**: YES — 3 waves
> **Critical Path**: rules_table → add_rule_form → integration

---

## Context

### Original Request
用户希望在项目中增加 TUI 界面，展示端口转发列表和设备列表，支持添加/删除转发规则。TUI 和 Web API 共存。

### Interview Summary
- **进入方式**: 默认启动即进 TUI，Web API 作为独立 std::thread 运行
- **运行架构**: 保留 `#[ntex::main]` + 两个 std::thread — ntex server 线程 + TUI 主线程（不迁移 tokio main）
- **交互方式**: 按 A 键弹出表单弹窗，依次输入监听端口、目标主机、目标端口
- **测试策略**: cargo test，覆盖核心逻辑 + agent 执行的 QA 场景

### Metis Review
**Identified Gaps (addressed)**:
- **运行架构**: 保留 `#[ntex::main]` + 两个 `std::thread::spawn` — ntex server 在独立线程（`.disable_signals()`），TUI 在 `#[ntex::main]` 的 `current_thread` runtime 上通过 `tokio::select!` 运行。原因: `#[ntex::main]` 是单线程运行时，`tokio::spawn()` panic；`ntex::rt::spawn()` = `spawn_local` 同线程阻塞 HTTP worker。经查阅 ntex issue #701 + 官方 test `web_server.rs`，two-std::thread 是公认方案。
- crossterm 0.29 `EventStream`: 确认存在且可用
- ratatui 0.30.2 + crossterm 0.29: 确认兼容
- 端口 1025 冲突: TUI 表单中将 1025 设为保留端口
- 非 TTY 环境: 检测并优雅退出
- 无数据状态: rules_table 显示 "No rules" 占位符

---

## Work Objectives

### Core Objective
将现有的纯 Web API 应用扩展为 TUI + Web API 并存模式，TUI 作为主要前端展示端口转发和设备映射信息，支持添加/删除转发规则，同时保持所有 Web API 接口正常工作。

### Concrete Deliverables
- `main.rs`: 重构为 tokio 主循环，ntex 服务后台运行，TUI 前景运行
- `src/tui/mod.rs`: TUI 模块入口
- `src/tui/app.rs`: App 状态、事件处理、渲染接口
- `src/tui/components/rules_table.rs`: 转发规则表格
- `src/tui/components/devices_table.rs`: 设备映射表格
- `src/tui/components/add_rule_form.rs`: 添加规则弹窗表单
- `tests/tui_integration.rs`: 核心逻辑测试

### Definition of Done
- [ ] `cargo check` pass（不超过已有的 2 个 dead-code warning）
- [ ] `cargo build` 成功
- [ ] `cargo run` 在 80x24 终端正常启动 TUI，Ctrl+C 退出且终端状态恢复
- [ ] `curl http://localhost:1025/api/list` 返回有效 JSON（含 `active_forwards`）
- [ ] `curl` 添加/删除转发规则与 TUI 列表实时同步

### Must Have
- TUI 启动时显示两个表格：转发规则 + 设备映射
- 按 A 键弹出表单，输入监听端口、目标主机、目标端口后添加规则
- 选中规则按 Del/Enter 删除
- 端口冲突（1025 或已占用端口）显示错误提示
- 自动刷新（每 500ms 从 AppState 拉取最新状态）
- Web API 所有端点继续正常工作
- `cargo run < /dev/null` 非 TTY 环境优雅退出

### Must NOT Have (Guardrails)
- 不添加新 Cargo 依赖
- 不修改 `port_service.rs` 的 public API
- 不通过 TUI 持久化规则到 YAML 文件
- 不集成工具扫描、设备发现、域名劫持 UI
- 不实现 TUI 主题系统或帮助面板（超过 `?` 静态快捷键列表）
- 不从 `src/tui/mod.rs` 引用不存在的项目类型（ProjectPath, Config, Database, GlobIO 等）

---

## Verification Strategy

### Test Decision
- **Infrastructure**: 无（项目无现有测试基础设施）
- **Automated tests**: Tests-after — 实现完成后添加 cargo test
- **Framework**: `cargo test`（Rust 内置测试框架）

### QA Policy
每个 task 包含 agent 执行的 QA 场景。证据保存到 `.omo/evidence/`。
- **API 验证**: Bash (curl) — 发送请求，断言 status + response fields
- **编译验证**: Bash (cargo check/build) — 断言 exit code 0
- **非 TTY 验证**: Bash — `cargo run < /dev/null`，断言 exit code 0，无 panic

---

## Execution Strategy

### Parallel Execution Waves

```
Wave 1 (Start Immediately — foundation):
├── Task 1: main.rs 重构（tokio 主循环 + ntex 后台）[deep]
└── Task 2: TUI 模块骨架（mod.rs + app.rs 状态管理）[quick]

Wave 2 (After Wave 1 — components, MAX PARALLEL):
├── Task 3: rules_table 组件 [visual-engineering]
├── Task 4: devices_table 组件 [quick]
└── Task 5: add_rule_form 弹窗表单 [visual-engineering]

Wave 3 (After Wave 2 — integration):
├── Task 6: TUI ↔ AppState 数据流集成 [unspecified-high]
├── Task 7: TUI 键盘交互（选择、删除、退出）[deep]
└── Task 8: cargo test + 错误处理 [deep]

Critical Path: Task 1 → Task 6 → Task 7 → Task 8
Parallel Speedup: ~50% faster than sequential
Max Concurrent: 3 (Wave 2)
```

### Dependency Matrix

| Task | Blocks | Blocked By |
|------|--------|------------|
| 1 | 2, 3, 4, 5 | - |
| 2 | 3, 4, 5 | 1 |
| 3 | 6 | 1, 2 |
| 4 | 6 | 1, 2 |
| 5 | 6, 7 | 1, 2 |
| 6 | 7 | 2, 3, 4, 5 |
| 7 | 8 | 5, 6 |
| 8 | - | 7 |

### Agent Dispatch Summary

- **Wave 1**: 2 tasks — T1 → `deep`, T2 → `quick`
- **Wave 2**: 3 tasks — T3 → `visual-engineering`, T4 → `quick`, T5 → `visual-engineering`
- **Wave 3**: 3 tasks — T6 → `unspecified-high`, T7 → `deep`, T8 → `deep`
- **Final**: F1-F4 parallel review

---

## TODOs

- [x] 1. **main.rs: 保留 `#[ntex::main]` + two-std::thread 架构**

  **What to do**:
  - **保留 `#[ntex::main]` 不变**（不迁移到 `#[tokio::main]`）
  - AppState 初始化 + 静态规则加载逻辑不变
  - 通过 `std::thread::spawn` 启动 **ntex server 线程**:
    - 在子线程中重建 `SystemRunner` + `HttpServer` 逻辑
    - 调用 `.disable_signals()` 关闭 ntex 默认 signal 处理
    - 通过 `tokio::sync::oneshot` 接收 TUI 线程的 shutdown 信号
    - 保留 AppState 的 Arc 克隆供 server 使用
  - **主线程** 直接运行 `tui::run(state)` （TUI 在 `#[ntex::main]` 的 tokio `current_thread` runtime 上运行）
  - 主线程 `run_app()` 中处理 Ctrl+C 信号，通过 oneshot 通知 ntex 线程停止
  - AppState (managed_tasks, device_map) 通过 `Arc<AppState>` 在两个线程间共享

  **Must NOT do**:
  - 不迁移到 `#[tokio::main]`（ntex `current_thread` runtime 与 `tokio::spawn()` 不兼容）
  - 不修改 port_service.rs、data.rs 的任何逻辑
  - 不改写 web_api.rs 的路由注册
  - 不使用 `ntex::rt::spawn()` 或 `spawn_blocking()`

  **Recommended Agent Profile**:
  - **Category**: `deep` — 涉及线程间协调、signal 处理、ntex server 独立运行
  - **Skills**: [] — 纯 Rust/ntex/std::thread 标准操作
  - **Skills Evaluated but Omitted**: 无 — 无需外部 skill

  **Parallelization**:
  - **Can Run In Parallel**: NO — 必须最先完成，为后续所有任务提供运行基础
  - **Parallel Group**: Wave 1 — 基础任务
  - **Blocks**: 2, 3, 4, 5, 6, 7, 8
  - **Blocked By**: None

  **References**:
  - `src/main.rs:1-80` — 当前 main 结构，需将 server 部分抽到 std::thread::spawn
  - ntex issue #701: [two-std::thread pattern](https://github.com/ntex-rs/ntex/issues/701) — ntex 社区公认方案
  - ntex 官方 test: [`web_server.rs`](https://github.com/ntex-rs/ntex/blob/main/ntex/tests/web_server.rs#L37-L44) — std::thread + ntex 分离
  - **关键**: ntex 的 `Server` 对象在 `tokio::spawn` 后会 panic（因为它假设 `current_thread` 运行时），必须在独立线程内构造 + 运行
  - 线程间通信: `tokio::sync::oneshot::channel::<()>` (shutdown 信号) + `Arc<AppState>` (共享状态)

  **Acceptance Criteria**:
  - [ ] `cargo check` pass（无新增 warning）
  - [ ] `cargo run` 启动后 `curl http://localhost:1025/api/list` 返回 200 + 有效 JSON
  - [ ] Ctrl+C 后进程退出码为 0，无 panic
  - [ ] ntex server 线程在 TUI 退出时正常关闭

  **QA Scenarios**:
  ```
  Scenario: Web API survives two-thread architecture
    Tool: Bash (curl)
    Preconditions: cargo run 在终端运行（用 script 包装模拟 TTY）
    Steps:
      1. script -q /dev/null -c "cargo run &" (后台启动)
      2. 等待 3s 后: curl -s -o /dev/null -w "%{http_code}" http://localhost:1025/api/list
      3. 断言: 返回 200
    Expected Result: HTTP 200, valid JSON body
    Evidence: .omo/evidence/task1-api-list.json

  Scenario: Ctrl+C graceful shutdown
    Tool: Bash
    Preconditions: cargo run 在前台运行
    Steps:
      1. 通过 tmux 发送 Ctrl+C (send-keys C-c)
      2. 检查退出码
    Expected Result: Exit code 0, no panic in output
    Evidence: .omo/evidence/task1-ctrlc.log

  Scenario: TUI thread and ntex thread don't interfere
    Tool: Bash (stress test)
    Steps:
      1. 启动 cargo run
      2. 在 TUI 终端反复按上下键 + 快速 curl /api/list 20 次
    Expected Result: TUI 不 crash，所有 curl 返回 200
    Evidence: .omo/evidence/task1-concurrency.log
  ```

  **Evidence to Capture**:
  - [ ] api-list.json (curl 响应体)
  - [ ] ctrlc.log (退出码 + 输出)
  - [ ] concurrency.log (线程干扰测试结果)

  **Commit**: YES
  - Message: `refactor(main): two-std::thread architecture (ntex server thread + TUI main thread)`
  - Files: `src/main.rs`

- [x] 2. **TUI 模块骨架: mod.rs + app.rs**

  **What to do**:
  - 重写 `src/tui/mod.rs` 为干净的模块入口（移除所有不属于当前项目的引用）
  - 创建 `src/tui/app.rs` 实现 `App` 结构体:
    - 字段: `render_requested` (bool, 是否需要重绘), `selected_rule` (usize, 当前选中行), `mode` (enum: Browse | AddRule | DeleteConfirm)
    - `new()` / `init()` 构造函数
    - `handle_key(key: Key) -> bool` — 处理全局按键
    - `should_draw() -> bool` / `clear_render_request()`
    - `render(f: &mut Frame, area: Rect)` — 框架渲染调用
  - 初始化终端: `enable_raw_mode`, `EnterAlternateScreen`, Terminal 创建
  - `run_app()` 主循环: `tokio::select!` — render tick (125ms/8fps), key events, exit
  - 添加 `isatty` 检测: 非 TTY 环境打印提示并直接运行后台模式（仅 Web API）
  - **屏幕布局设计**（上下三层分割）:
    - 上层 (30%): 标题栏 "Atlas-Network Controller" + 版本号
    - 中层 (60%): 左右分割 — 左半 rules_table | 右半 devices_table（用 `Constraint::Percentage`）
    - 底层 (10%): status bar — 显示操作结果消息、当前模式提示、快捷键指引
  - `render()` 中实现 Layout 分割：`Layout::vertical` outer，`Layout::horizontal` middle

  **Must NOT do**:
  - 不引入 chrono、ProjectPath、Config、GlobIO、Database 等不存在的项目类型
  - 不复制 mod.rs 参考代码中的 panic_hook 或 config_watcher 逻辑

  **Recommended Agent Profile**:
  - **Category**: `quick` — 结构化代码，无复杂逻辑
  - **Skills**: [] — 标准 ratatui/crossterm 模板
  - **Skills Evaluated but Omitted**: 无

  **Parallelization**:
  - **Can Run In Parallel**: YES — Wave 1 中的 T2
  - **Parallel Group**: Wave 1 (with T1)
  - **Blocks**: 3, 4, 5
  - **Blocked By**: 1

  **References**:
  - `src/tui/mod.rs:90-252` — 参考 `run_app()` select! 循环结构
  - crossterm: `crossterm::event::EventStream` + `tokio::stream::StreamExt::next`
  - ratatui: `Terminal::new(CrosstermBackend::new(stdout))`
  - `isatty`: `std::io::IsTerminal::is_terminal(&std::io::stdout())`

  **Acceptance Criteria**:
  - [ ] `cargo check` pass
  - [ ] `cargo run` 在 TTY 中显示空 ratatui 窗口（无 panic）
  - [ ] `cargo run < /dev/null` 打印提示并正常进入后台模式（exit 0）
  - [ ] Ctrl+C 退出后终端恢复正常（光标可见）

  **QA Scenarios**:
  ```
  Scenario: TUI skeleton renders in TTY
    Tool: Bash (script/tmux)
    Preconditions: cargo check pass
    Steps:
      1. script -q /dev/null -c "cargo run & sleep 2"
      2. 检查进程是否运行且无 panic 输出
    Expected Result: 进程存活 > 2s，无错误输出
    Evidence: .omo/evidence/task2-tty-render.log

  Scenario: Non-TTY fallback
    Tool: Bash
    Steps:
      1. cargo run < /dev/null 2>&1; echo "EXIT:$?"
    Expected Result: Exit code 0, no panic backtrace
    Evidence: .omo/evidence/task2-notty.log
  ```

  **Evidence to Capture**:
  - [ ] tty-render.log (进程存活证据)
  - [ ] notty.log (非 TTY exit code)

  **Commit**: YES
  - Message: `feat(tui): add TUI module skeleton with app state and render loop`
  - Files: `src/tui/mod.rs`, `src/tui/app.rs`

- [x] 3. **rules_table 组件: 转发规则列表**

  **What to do**:
  - 创建 `src/tui/components/rules_table.rs`
  - 读取 `AppState.managed_tasks` 构建表格数据
  - 每行显示: `监听端口 | 目标地址 | 状态`
  - 支持行选择（上下箭头，高亮当前选中行）
  - 无数据时显示 "No forwarding rules" 占位符 + 提示 "Press 'a' to add"
  - 超长字符串截断 + `...` 后缀

  **Must NOT do**:
  - 不在 table 中显示 SystemInfo 信息（用户只要求 1,2）
  - 不在 table 中显示 hijacking_cache（那是设备映射信息）

  **Recommended Agent Profile**:
  - **Category**: `visual-engineering` — UI 组件
  - **Skills**: [] — 标准 ratatui Block/Table 模式
  - **Skills Evaluated but Omitted**: ui-ux-pro-max — 不需要设计系统级别的设计决策

  **Parallelization**:
  - **Can Run In Parallel**: YES — 与 T4, T5 并行
  - **Parallel Group**: Wave 2 (with T4, T5)
  - **Blocks**: 6
  - **Blocked By**: 1, 2

  **References**:
  - `src/port_service.rs:13-17` — `ForwardRule` { port, target }
  - `src/port_service.rs:26-28` — `managed_tasks: HashMap<u16, (tx, ForwardRule)>`
  - ratatui Table: `ratatui::widgets::Table`, `Row`, `Cell`, `Block`, `Borders`
  - ratatui 选中行高亮: `Modifier::REVERSED` + `style()`

  **Acceptance Criteria**:
  - [ ] `cargo check` pass
  - [ ] 表格在有数据时正确显示 3 列
  - [ ] 表格在无数据时显示占位符文本
  - [ ] 目标地址超长时正确截断为 `...`

  **QA Scenarios**:
  ```
  Scenario: Rules table renders with data
    Tool: Bash
    Steps:
      1. 启动 app，通过 curl 添加一条规则: curl -s http://localhost:1025/api/add/8080/127.0.0.1/80
      2. 通过 tmux 截图检查 TUI
    Expected Result: 表格包含一行: 8080 | 127.0.0.1:80 | active
    Evidence: .omo/evidence/task3-table-with-data.png

  Scenario: Rules table empty state
    Tool: Bash
    Steps:
      1. 删除所有规则后检查 TUI
    Expected Result: 显示 "No forwarding rules" 文本
    Evidence: .omo/evidence/task3-table-empty.png
  ```

  **Evidence to Capture**:
  - [ ] task3-table-with-data.png (tmux 截图)
  - [ ] task3-table-empty.png

  **Commit**: YES
  - Message: `feat(tui): add forwarding rules table component`
  - Files: `src/tui/components/rules_table.rs`

- [x] 4. **devices_table 组件: 设备映射列表**

  **What to do**:
  - 创建 `src/tui/components/devices_table.rs`
  - 读取 `AppState.device_map` 构建数据 (String -> String)
  - 每行显示: `域名 | 映射IP`
  - 无数据时显示 "No device mappings" 占位符
  - 与 rules_table 共用 UI 风格（Block 边框、Table 样式）

  **Must NOT do**:
  - 不显示 SystemInfo 服务详情
  - 不支持对 device mapping 进行 CRUD（用户只要求转发规则管理）

  **Recommended Agent Profile**:
  - **Category**: `quick` — 与 rules_table 类似，纯展示
  - **Skills**: [] — 复制 rules_table 模式
  - **Skills Evaluated but Omitted**: 无

  **Parallelization**:
  - **Can Run In Parallel**: YES — 与 T3, T5 并行
  - **Parallel Group**: Wave 2 (with T3, T5)
  - **Blocks**: 6
  - **Blocked By**: 1, 2

  **References**:
  - `src/port_service.rs:30` — `device_map: HashMap<String, String>` (domain -> IP)
  - `src/tui/components/rules_table.rs` — 组件结构参考（同 wave，可 copy 模式）
  - ratatui Table/Block 同上

  **Acceptance Criteria**:
  - [ ] `cargo check` pass
  - [ ] 有数据时显示两列表格
  - [ ] 无数据时显示 "No device mappings"

  **QA Scenarios**:
  ```
  Scenario: Devices table renders with mapping
    Tool: Bash
    Steps:
      1. 通过 curl 设置一条劫持规则: curl -X POST http://localhost:1025/api/set_dyn -H "Content-Type: application/json" -d '{"target_domain":"test.atlas","cached_ip":"192.168.1.1"}'
      2. 检查 TUI 设备表格
    Expected Result: 表格包含一行: test.atlas | 192.168.1.1
    Evidence: .omo/evidence/task4-devices-table.png

  Scenario: Devices table empty state
    Tool: Bash
    Steps: 检查无映射时的渲染
    Expected Result: "No device mappings" 占位符
    Evidence: .omo/evidence/task4-devices-empty.png
  ```

  **Evidence to Capture**:
  - [ ] task4-devices-table.png
  - [ ] task4-devices-empty.png

  **Commit**: YES
  - Message: `feat(tui): add device mappings table component`
  - Files: `src/tui/components/devices_table.rs`

- [x] 5. **add_rule_form 弹窗: 添加转发规则表单**

  **What to do**:
  - 创建 `src/tui/components/add_rule_form.rs`
  - 按 `A` 键触发，显示全屏/半屏弹窗表单
  - 输入项依次: 监听端口 (u16)、目标主机 (String)、目标端口 (u16)
  - 输入验证:
    - 端口范围: 1-65535
    - 保留端口: 1025（admin API）显示 "Port 1025 is reserved" 错误
    - 主机不能为空
  - 提交后调用 `port_service::add_port_service(port, target, state)`
  - 成功: 关闭表单，刷新列表。失败: 显示 `add_port_service` 返回的错误信息
  - 按 `Esc` 取消
  - 输入格式: 类似 ratatui 的 `Paragraph` + `Input` widget，光标在输入框中

  **Must NOT do**:
  - 不在表单中实现规则持久化到 YAML
  - 不实现复杂的 tab 导航或多页表单

  **Recommended Agent Profile**:
  - **Category**: `visual-engineering` — UI 交互组件
  - **Skills**: [] — ratatui Input + Paragraph
  - **Skills Evaluated but Omitted**: 无

  **Parallelization**:
  - **Can Run In Parallel**: YES — 与 T3, T4 并行
  - **Parallel Group**: Wave 2 (with T3, T4)
  - **Blocks**: 6, 7
  - **Blocked By**: 1, 2

  **References**:
  - `src/port_service.rs:86-101` — `add_port_service(port: u16, target: String, state: Arc<AppState>) -> String`
  - ratatui Input widget: `ratatui::widgets::Input` (或自定义 Paragraph 显示光标)
  - `app.rs:Mode enum` — `AddRule` 状态需在 Task 2 的 App 中定义
  - 端口 1025 = `ADMIN_BIND` 在 main.rs

  **Acceptance Criteria**:
  - [ ] `cargo check` pass
  - [ ] 按 A 键弹出表单
  - [ ] 提交合法规则后，`curl /api/list` 包含该规则
  - [ ] 提交端口 1025 显示 "Port 1025 is reserved" 错误
  - [ ] 提交端口 0 或 99999 显示格式错误
  - [ ] 按 Esc 取消，表单消失返回列表

  **QA Scenarios**:
  ```
  Scenario: Add valid rule via form
    Tool: tmux (interactive)
    Steps:
      1. 按 A 打开表单
      2. 输入: listen_port=8080, host=127.0.0.1, t_port=80
      3. 回车提交
      4. curl -s http://localhost:1025/api/list | grep 8080
    Expected Result: curl 输出包含 port 8080，表单关闭
    Evidence: .omo/evidence/task5-add-valid.log

  Scenario: Reject reserved port 1025
    Tool: tmux
    Steps:
      1. 按 A, 输入 listen_port=1025
    Expected Result: 表单显示 "Port 1025 is reserved" 错误，不提交
    Evidence: .omo/evidence/task5-port1025.png

  Scenario: Reject invalid port range
    Tool: tmux
    Steps:
      1. 按 A, 输入 listen_port=99999
    Expected Result: 表单显示格式错误
    Evidence: .omo/evidence/task5-port-invalid.png
  ```

  **Evidence to Capture**:
  - [ ] task5-add-valid.log (curl 验证)
  - [ ] task5-port1025.png (错误提示截图)
  - [ ] task5-port-invalid.png

  **Commit**: YES
  - Message: `feat(tui): add forwarding rule form with validation`
  - Files: `src/tui/components/add_rule_form.rs`

- [x] 6. **TUI ↔ AppState 数据流集成**

  **What to do**:
  - 在 `app.rs` 中将 `AppState` 注入 TUI App
  - 实现自动刷新: 在 render tick 分支，每 500ms 从 `AppState` 拉取最新数据
    - `managed_tasks` → 转发规则列表
    - `device_map` → 设备映射列表
  - 实现 `update()` 方法，触发组件数据刷新
  - 确保从 Web API 做的修改也能实时反映在 TUI 中
  - 添加 `?` 快捷键显示静态快捷键列表（覆盖层，按 `?` 关闭）

  **Must NOT do**:
  - 不实现 config_watcher 或文件热加载
  - 不实现 TUI 与 Web API 的双向广播（TUI 直接读 AppState 即可）

  **Recommended Agent Profile**:
  - **Category**: `unspecified-high` — 中等复杂度集成
  - **Skills**: [] — 标准 Arc 共享状态模式
  - **Skills Evaluated but Omitted**: 无

  **Parallelization**:
  - **Can Run In Parallel**: NO — 依赖 1-5
  - **Parallel Group**: Wave 3
  - **Blocks**: 7
  - **Blocked By**: 1, 2, 3, 4, 5

  **References**:
  - `src/main.rs` — AppState 结构，需在 TUI App::new() 中注入
  - `src/tui/app.rs` — 需添加 `state: Arc<AppState>` 字段
  - `src/port_service.rs` — `managed_tasks`, `device_map` 读写接口
  - 刷新间隔: 100ms render tick + 500ms data refresh（在 tick 里用计数器控制）

  **Acceptance Criteria**:
  - [ ] `cargo check` pass
  - [ ] 通过 curl 添加规则后，TUI 在 1s 内显示新规则
  - [ ] 通过 curl 删除规则后，TUI 在 1s 内移除旧规则
  - [ ] `?` 键显示快捷键列表，按任意键关闭

  **QA Scenarios**:
  ```
  Scenario: TUI auto-refreshes after curl add
    Tool: Bash (multi-step)
    Steps:
      1. 启动 app（tmux 中运行 TUI）
      2. curl -s http://localhost:1025/api/add/8081/127.0.0.1/81
      3. 等待 1s，检查 TUI 是否显示 8081
    Expected Result: TUI rules table 在 1s 内包含 8081
    Evidence: .omo/evidence/task6-auto-refresh.log

  Scenario: ? key shows shortcuts overlay
    Tool: tmux
    Steps:
      1. 按 ? 显示快捷键列表
      2. 按任意键关闭
    Expected Result: 列表显示 A=添加, Esc=取消, ?=帮助 等
    Evidence: .omo/evidence/task6-help.png
  ```

  **Evidence to Capture**:
  - [ ] task6-auto-refresh.log
  - [ ] task6-help.png

  **Commit**: YES
  - Message: `feat(tui): integrate AppState data flow with auto-refresh`
  - Files: `src/tui/app.rs` (modified), `src/main.rs` (state injection)

- [x] 7. **TUI 键盘交互: 行选择 + 删除 + 退出**

  **What to do**:
  - 在 `app.rs handle_key` 中实现:
    - `↑`/`↓`: 上下移动选中行（在 rules_table 中循环）
    - `Del`/`x`: 删除选中规则 → 调用 `port_service::delete_port_service(port, state)`
    - `Enter`: 确认删除（如需要二次确认）
    - `Esc`: 关闭表单/确认弹窗
    - `q` 或 `Ctrl+C`: 退出应用
  - 删除后刷新列表，显示操作结果
  - 删除操作后的状态反馈（底部 status bar 显示 "Deleted port XXX"）

  **Must NOT do**:
  - 不实现翻页（当前数据量不大，不需要）
  - 不实现搜索/过滤

  **Recommended Agent Profile**:
  - **Category**: `deep` — 状态机 + 多组件交互
  - **Skills**: [] — 标准 crossterm Key 处理
  - **Skills Evaluated but Omitted**: 无

  **Parallelization**:
  - **Can Run In Parallel**: NO — 依赖 5, 6
  - **Parallel Group**: Wave 3 (with T8)
  - **Blocks**: 8
  - **Blocked By**: 5, 6

  **References**:
  - `src/port_service.rs:110-118` — `delete_port_service(port: u16, state: Arc<AppState>) -> String`
  - `src/tui/app.rs` — Mode enum, handle_key
  - crossterm Key: `KeyCode::Up`/`Down`/`Delete`/`Esc`/`Enter`, `KeyModifiers::CONTROL`

  **Acceptance Criteria**:
  - [ ] `cargo check` pass
  - [ ] ↑/↓ 在规则列表间移动选中
  - [ ] 按 Del/x 删除选中规则，`curl /api/list` 验证规则已移除
  - [ ] 删除后 TUI 列表更新，status bar 显示结果
  - [ ] q/Ctrl+C 退出，终端恢复

  **QA Scenarios**:
  ```
  Scenario: Delete rule via keyboard
    Tool: tmux + Bash (curl verify)
    Steps:
      1. 启动 app，添加两条规则 (8080, 8081)
      2. 用 ↑ 选中 8081，按 Del/x 删除
      3. curl -s http://localhost:1025/api/list | grep 8081
    Expected Result: grep 无输出（规则已删除），TUI 列表更新
    Evidence: .omo/evidence/task7-delete.log

  Scenario: Navigate with arrow keys
    Tool: tmux
    Steps:
      1. 添加 3 条规则
      2. 按 ↓ 几次切换选中行
      3. 截图验证高亮行变化
    Expected Result: 高亮行随按键移动
    Evidence: .omo/evidence/task7-navigate.png
  ```

  **Evidence to Capture**:
  - [ ] task7-delete.log
  - [ ] task7-navigate.png

  **Commit**: YES
  - Message: `feat(tui): add keyboard navigation and delete rule interaction`
  - Files: `src/tui/app.rs` (modified)

- [x] 8. **cargo test + 错误处理完善**

  **What to do**:
  - 创建 `tests/tui_integration.rs` 测试:
    - 测试 `add_port_service` 端口冲突（同一端口重复添加）
    - 测试 `delete_port_service` 对不存在的端口返回 "not active"
    - 测试 `view_rules` 返回格式
  - 完善 TUI 错误显示:
    - 底部 status bar 显示操作结果（成功/失败消息）
    - 消息保留 3s 后自动消失
  - 全局错误边界: TUI 渲染 panic 恢复（简化版 panic hook，不调用 crash.log）

  **Must NOT do**:
  - 不实现 config_watcher 测试
  - 不为 UI 渲染编写 mock 测试（TUI rendering 通过 QA 场景验证）

  **Recommended Agent Profile**:
  - **Category**: `deep` — 测试 + 错误处理
  - **Skills**: [] — 标准 cargo test + tokio 测试
  - **Skills Evaluated but Omitted**: 无

  **Parallelization**:
  - **Can Run In Parallel**: NO — 依赖 7
  - **Parallel Group**: Wave 3 (with T7)
  - **Blocks**: Final verification
  - **Blocked By**: 7

  **References**:
  - `src/port_service.rs` — 所有 public 函数可测试
  - Rust test: `#[tokio::test]`
  - AppState: 需在测试中 mock（创建空的 managed_tasks + device_map）

  **Acceptance Criteria**:
  - [ ] `cargo test` pass（至少 3 个测试用例）
  - [ ] `cargo check` 无新增 warning
  - [ ] 底部 status bar 正确显示操作结果

  **QA Scenarios**:
  ```
  Scenario: cargo test passes
    Tool: Bash
    Steps:
      1. cargo test 2>&1
    Expected Result: exit 0, all tests pass
    Evidence: .omo/evidence/task8-test-output.log

  Scenario: Error status bar appears
    Tool: tmux
    Steps:
      1. 尝试添加端口 1025（被拒绝）
      2. 截图底部 status bar
    Expected Result: status bar 显示 "Port 1025 is reserved" 消息
    Evidence: .omo/evidence/task8-statusbar.png
  ```

  **Evidence to Capture**:
  - [ ] task8-test-output.log
  - [ ] task8-statusbar.png

  **Commit**: YES
  - Message: `test(tui): add integration tests for port service operations`
  - Files: `tests/tui_integration.rs`

---

## Final Verification Wave (MANDATORY)

- [x] F1. **Plan Compliance Audit** — oracle — APPROVE
- [x] F2. **Code Quality Review** — unspecified-high — APPROVE
- [x] F3. **Real Manual QA** — unspecified-high — APPROVE
- [x] F4. **Scope Fidelity Check** — deep — APPROVE

---

## Commit Strategy

| # | Message | Files |
|---|---------|-------|
| 1 | `refactor(main): switch to tokio runtime with background ntex server` | `src/main.rs` |
| 2 | `feat(tui): add TUI module skeleton with app state and render loop` | `src/tui/mod.rs`, `src/tui/app.rs` |
| 3 | `feat(tui): add forwarding rules table component` | `src/tui/components/rules_table.rs` |
| 4 | `feat(tui): add device mappings table component` | `src/tui/components/devices_table.rs` |
| 5 | `feat(tui): add forwarding rule form with validation` | `src/tui/components/add_rule_form.rs` |
| 6 | `feat(tui): integrate AppState data flow with auto-refresh` | `src/tui/app.rs`, `src/main.rs` |
| 7 | `feat(tui): add keyboard navigation and delete rule interaction` | `src/tui/app.rs` |
| 8 | `test(tui): add integration tests for port service operations` | `tests/tui_integration.rs` |

---

## Success Criteria

### Verification Commands
```bash
cargo check          # Expected: 0 new warnings
cargo build          # Expected: exit 0
cargo test           # Expected: all pass
cargo run < /dev/null # Expected: exit 0, no panic
curl http://localhost:1025/api/list  # Expected: 200 + valid JSON
```

### Final Checklist
- [ ] All "Must Have" present (tables, form, delete, auto-refresh, web API)
- [ ] All "Must NOT Have" absent (no new deps, no yaml persistence, no scanning, no hijacking UI)
- [ ] All tests pass
- [ ] Terminal safety (Ctrl+C, non-TTY, resize)
