# Atlas-Network Controller v2.0 — 架构分析

> 本文档针对已弃用的 `src/` 代码（现位于 `_deprecated_src/`），作为后续重构的架构参考基线。
> 分析基线 commit：`45b8aa9 feat(tui): add tab navigation system with Overview/Gateway/HTML Tools`

## 1. 项目定位

运行在 **Termux（安卓）/ Linux** 上的个人网络管理单二进制程序，三大能力：

1. **端口转发网关**：四层 TCP 流转发，支持"虚拟域名 → 真实 IP"透明劫持
2. **网络诊断 API**：本机 IP 分类普查、nmap 存活扫描、traceroute 路径追踪
3. **HTML 抓取工具**：网页抓取并转换为 Markdown，本地按域名缓存

控制面为 **TUI + HTTP REST 双入口**，共享同一份内存状态。

设计愿景（见 `Docs/I goal.md`）：多设备互联代理集群，各设备通过 1025 端口互相发现与上报；当前版本该闭环**尚未实现**（详见 §8 缺口）。

## 2. 模块地图

```
src/
├── main.rs           # 入口：双线程架构编排、静态规则装载、优雅关停
├── data.rs           # 配置层：YAML 模板/加载、数据结构定义（SystemInfo、转发规则、劫持规则）
├── port_service.rs   # 核心：TCP 转发循环、规则增删、劫持映射表（含单元测试）
├── web_api.rs        # /api 作用域：管理 REST API
├── tools.rs          # /tools 作用域：网络诊断（调用系统 nmap/traceroute）
├── html_fetch.rs     # HTML 抓取/转换/缓存（含单元测试）
└── tui/
    ├── mod.rs        # TUI 入口封装
    ├── app.rs        # 主循环、状态机、键位处理、渲染编排（797 行，最大单文件）
    └── components/   # rules_table / devices_table / add_rule_form 渲染组件
```

依赖要点：`ntex`（HTTP，tokio 兼容特性）、`tokio`（异步转发）、`ratatui + crossterm`（TUI）、`reqwest`（抓取）、`html-to-markdown-rs`、`directories`（跨平台配置目录）、`local-ip-address`（网卡枚举）。

## 3. 运行时架构（main.rs）

```
进程
├── 主线程 (tokio runtime)
│   ├── 启动：加载 default_port.yaml → 逐条 add_port_service (仅 Direct 模式)
│   ├── TUI 事件循环 (若 stdout 为 TTY；否则 headless 等 Ctrl+C)
│   └── 退出时：oneshot 发送关停信号 → join 服务线程
└── std::thread "ntex-server"
    └── ntex 单线程 runtime：HTTP 服务器 0.0.0.0:1025
        ├── /api/*    管理 API (web_api)
        ├── /tools/*  诊断 API (tools)
        └── /*        ntex-files 静态托管 ./dist (Vite 前端产物)
```

**关键决策**：ntex runtime 是 current_thread 单线程模型，必须与 TUI 的 tokio 多线程 runtime 分线程隔离，否则 HTTP worker 会被阻塞（main.rs 注释中明确标注为 CRITICAL）。

**共享状态**（`Arc<AppState>`，TUI 与 HTTP 双端读写）：

| 字段 | 类型 | 用途 |
|---|---|---|
| `managed_tasks` | `Mutex<HashMap<u16, (oneshot::Sender, ForwardRule)>>` | 运行中转发任务：监听端口 → (取消信号, 规则) |
| `device_map` | `RwLock<HashMap<String, String>>` | 域名劫持表：虚拟域名 → 最新真实 IP |

## 4. 核心数据流：透明劫持转发（port_service.rs）

```
client ──TCP──> 0.0.0.0:{listen_port} (start_proxy_loop accept)
                    │  spawn per connection
                    ▼
        解析 target "host:port"
                    │
        host 命中 device_map？──是──> 替换为 cached_ip:port
                    │否
                    ▼
        TcpStream::connect(final_target)  [3s timeout]
                    ▼
        tokio::io::copy_bidirectional  双向流转发
```

特性：
- **每次建连时实时查表**，IP 漂移对上层规则透明，无需重启
- 重复端口 `add_port_service` 先 `stop_existing_task`（覆盖语义）
- 增删均通过 `oneshot` 取消信号实现，不中断进程
- `view_rules` 输出 `RulesSnapshot { active_forwards, hijacking_cache }` JSON 全景

## 5. HTTP API 清单

| 路由 | 方法 | 功能 |
|---|---|---|
| `GET /api/index` | GET | 返回本机名片（读 `system_info.yaml`） |
| `GET /api/list` | GET | 转发规则 + 劫持缓存 JSON |
| `GET /api/add/{监听端口}/{主机}/{目标端口}` | GET | 添加转发（静态 IP 或虚拟域名统一入口） |
| `GET /api/delete/{端口}` | GET | 停止指定转发 |
| `POST /api/set_dyn` | POST | 手动写入 `{target_domain, cached_ip}` 劫持映射 |
| `GET /tools/ips` | GET | 网卡 IP 普查：IPv4/v6 × 公网/私网分类（过滤回环；v6 位运算识别 2000::/3 全球单播） |
| `GET /tools/scan/{网段}` | GET | `nmap -sn` 局域网存活发现 |
| `GET /tools/trace/{目标}` | GET | `traceroute -I -n -q 1`，逐跳解析合法 IP |

注：写操作使用 GET/POST 而非 RESTful 语义（add/delete 均为 GET）；`tools.rs` 中同步阻塞的 `Command` 直接跑在异步 handler 内，仅适合低频诊断。

## 6. 配置层（data.rs）

- 配置目录：`directories::ProjectDirs("org","oelabs","atlas_network")`，首次运行自动落盘模板
- `system_info.yaml`：本机身份（domain + services 列表），本地仅作为被查询的数据源，零逻辑占用
- `default_port.yaml`：静态转发规则 `AutoForwardRule { listen_port, target, mode, description }`
- `ForwardMode`：`Direct`（四层 TCP，已实现）/ `Pingora`（七层，仅预留枚举变体，未实现）
- `DynForwardRule { target_domain, cached_ip }`：仅内存缓存，不落盘

## 7. TUI（tui/app.rs）

**状态机**：`Mode = Browse | AddRule | DeleteConfirm | HtmlInput | HtmlLoading`，`Tab = Overview | Gateway | HtmlTools`

- Tab 切换：`1/2/3` 或 `Alt+←/→`；Overview = 规则表 + 设备/劫持表；Gateway = **占位（待实现）**；HTML Tools = URL/Cookie/UA 表单
- 键位：`a` 新增表单（三字段 Tab 导航 + 端口解析校验）→ `pending_add`；`x/Del` 删除确认弹窗 → `pending_delete`；`?` 帮助浮层
- HTML Tools：Enter 触发 `pending_fetch` → `tokio::spawn` + `select!` 非阻塞抓取（Esc 可取消），`x` 切换 HTML/Markdown 视图
- 循环模型：125ms render tick + 500ms 数据自动刷新 + `EventStream` 键盘事件；**副作用（增删/抓取）延迟到主循环的 pending_* 队列处理**，键位处理函数保持纯状态变更
- 崩溃保护：panic hook 中恢复终端（disable_raw_mode + LeaveAlternateScreen）

## 8. 已知缺口与债务（重构输入）

1. **集群发现闭环缺失**：`device_map` 只能靠 `POST /api/set_dyn` 人工写入；`devices_port.yaml` / `dynport.yaml` 自动匹配映射仍在 deprecated 模板中，设备间互相发现/上报未实现
2. **Pingora 七层模式**：枚举存在，逻辑未实现
3. **劫持表不持久化**：进程重启后 `device_map` 清空
4. **写接口非幂等 REST 语义**（add/delete 用 GET）
5. **tools.rs 阻塞式 Command** 跑在异步 handler，高频调用会卡住 ntex 单线程 runtime
6. **app.rs 过大**（797 行）：状态机、键位、渲染编排混杂，HTML Tools 逻辑内联而非组件化
7. `data.rs` 中 `DEVICE_TEMPLATE`/`DYNAMIC_TEMPLATE` 已标 `#[deprecated]`，属可清理死代码

## 9. 测试与验证现状

- `port_service.rs`：5 个 `#[tokio::test]`（增删往返、JSON 快照格式、劫持写入、删不存在端口）
- `html_fetch.rs`：17 个单测（域名提取、URL 规范化/scheme 拒绝、Cookie 解析、缓存路径、HTML→MD 转换）
- TUI 无测试（键位/渲染为纯函数部分可测但未覆盖）；`dist/` 内有一份早期 Vite 前端构建产物（含嵌套 `dist/dist` 冗余）
