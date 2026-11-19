//! openai.json v2 配置域：FileDoc v2 同构存储 + endpoint/route CRUD + apikey 脱敏视图。
//!
//! 钉死接口与语义见 `.omo/plans/openai-pool-upscale.md`（Must-have「存储 v2」条 +
//! 决议账 `.omo/drafts/openai-pool-upscale.md`，执行指令 1/8 必守）。要点（语义即法律）：
//! - 配置文件路径：默认 `project_dir()/openai.json`；环境变量 `ATLAS_OPENAI_CONFIG`
//!   **单独覆盖**此一路径（[`config_path`]；值原样采用，不展开 `~`，其余子系统路径不受影响）。
//!   无迁移逻辑——文件搬迁由用户自行为，新路径缺档 = 空表 + warn（走既有 fail-soft 同路）。
//!   CLI 面待 main.rs 用户域收敛后追加，当前仅环境变量入口。
//! - 文件形（v2，破坏性变更，**不迁移**）：
//!   `{"version":2,"endpoints":[{id,url,apikey,active_limit,failover_hops,failover:Target|null,
//!   upscale:[[Target..]..]}],"routes":{名:{"targets":[Target,..]}}}`，
//!   `Target={"endpoint":u32,"model":str}`。`modelnames` 与文件内 `next_id` 删除。
//! - [`OpenaiStore::load_from`]：
//!   - `version` 必填=2；缺/错/类型错/损坏 → `log::warn!` + 空表，**原文件字节保真**
//!     （v1 旧档即落此路）；未知字段宽容（serde 默认忽略，不 deny）。
//!   - 字段默认（缺键不炸整档）：`active_limit=3`、`failover_hops=4`、`upscale=[]`、
//!     `failover=null`；**超范围**（active_limit<0 → 默认 3[指令1]，0 本身合法；
//!     failover_hops ∉ 1..=16 → 默认 4）→ warn + 该项默认、条目保留；类型错=整档 fail-soft。
//!   - apikey 含头值非法字符的端点逐条 skip + warn（[`apikey_illegal]，F2 V-1）；
//!     悬空引用处置[指令8]：路由池/升档成员**剔除该项**、failover 指针**置 null**、
//!     剔后池空 → **整条路由 skip**，全部 warn、条目（文件）保真。自指容灾合法。
//! - `save`：写 `{path}.tmp` 后 `rename`，原子落盘（强制）；空表也写
//!   `{"version":2,"endpoints":[],"routes":{}}`。routes 为 BTreeMap（声明性偏离：
//!   保存键字典序规范化；重复 JSON 键 serde last-wins）。
//! - `next_id` 不落盘：装载时 = max(文件端点 id)+1（含被 skip 条目，下限 1），
//!   会话内 add 单调 +1（跨重启 id 复用为决议账 O9 认可行为）。
//! - apikey 脱敏（[`mask_apikey`]）贯穿 view/回显；全 key 永不入 log。
//! - `endpoint_remove` 引用闸（v2 扩展）：被路由池成员、任一端点 upscale 成员、
//!   任一端点 failover 指针引用 → 拒删，中文错误列全部引用方。
//! - [`OpenaiStore::endpoint_add_full`]：控制面 add 全字段入口（None 字段落默认；
//!   指针/成员引用与 update 同闸）；[`OpenaiStore::route_update`]：改名 + 整池替换
//!   （remove+insert 在同一 store 写锁内完成，外部观察者不见中间态）。
//! - 本模块无锁：外层 RwLock（快照-克隆-放锁）属装配；无 HTTP/metrics 代码。
//! - 在途闸与 RR 游标在同域 [`pool`] 模块（[`pool::LoadGauge`]）。

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::prelude;

/// `active_limit` 字段默认值（超范围回退同值，执行指令 1）。
const DEFAULT_ACTIVE_LIMIT: u32 = 3;
/// `failover_hops` 字段默认值（超范围回退同值）。
const DEFAULT_FAILOVER_HOPS: u32 = 4;

/// 路由目标（openai.json `Target` 形）：端点 id + 上游真实模型名。
/// 路由池成员与端点升档成员共用此形。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RouteTarget {
    pub endpoint: u32,
    pub model: String,
}

/// 一条上游端点规则（openai.json `endpoints` 元素，v2 内存形）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EndpointRule {
    pub id: u32,
    pub url: String,
    pub apikey: String,
    /// 升档探测在途闸上限（0=不限；仅升档探测路径受闸，见计划「执行语义」条）。
    pub active_limit: u32,
    /// 容灾链跳数上限（合法域 1..=16，按单链独立计数）。
    pub failover_hops: u32,
    /// 容灾指针（**自带 endpoint + model**，「容灾模型可递归容灾」；自指合法；
    /// 悬空/空模型在装载时置 null）。
    pub failover: Option<RouteTarget>,
    /// 升档组（组序 × 组内成员；执行层仅空闲成员受闸试发）。
    pub upscale: Vec<Vec<RouteTarget>>,
}

/// 路由池（openai.json `routes` 值形）：`{"targets":[Target,..]}`，池 ≥1（空池拒）。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct RoutePool {
    #[serde(default)]
    pub targets: Vec<RouteTarget>,
}

/// openai.json 文件形态（载入用 i64 宽容解析超范围值，落盘回 u32 域）：
/// `{"version":2,"endpoints":[...],"routes":{名:{"targets":[..]}}}`。
#[derive(Serialize, Deserialize)]
struct FileDoc {
    version: u32,
    endpoints: Vec<RawEndpoint>,
    routes: BTreeMap<String, RoutePool>,
}

/// 文件端点条目：两个数值字段用 i64 收（负值/超界 = 「超范围 → 默认 + warn」而非
/// 整档拒；类型错如字符串仍整档 fail-soft，serde 类型系统天然区分）。
#[derive(Serialize, Deserialize)]
struct RawEndpoint {
    id: u32,
    url: String,
    apikey: String,
    #[serde(default = "default_active_limit")]
    active_limit: i64,
    #[serde(default = "default_failover_hops")]
    failover_hops: i64,
    #[serde(default)]
    failover: Option<RouteTarget>,
    #[serde(default)]
    upscale: Vec<Vec<RouteTarget>>,
}

fn default_active_limit() -> i64 {
    DEFAULT_ACTIVE_LIMIT as i64
}
fn default_failover_hops() -> i64 {
    DEFAULT_FAILOVER_HOPS as i64
}

/// 端点脱敏视图（view/回显一律以此出行，全 key 不出存储）。
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct EndpointView {
    pub id: u32,
    pub url: String,
    /// 已按 [`mask_apikey`] 打码。
    pub apikey: String,
    pub active_limit: u32,
    pub failover_hops: u32,
    pub failover: Option<RouteTarget>,
    pub upscale: Vec<Vec<RouteTarget>>,
}

/// 配置视图（GET /openai 数据形；apikey 恒脱敏，routes 值 `{"targets":[..]}`）。
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct StoreView {
    pub endpoints: Vec<EndpointView>,
    pub routes: BTreeMap<String, RoutePool>,
}

/// [`EndpointPatch`]：`endpoint_update` 的补丁形。`None` = 不改；
/// `upscale: Some(..)` 整组替换（`Some(vec![])` = 清空）；
/// `failover: Some(Some(ptr))` 重指（指针自带 endpoint+model）/ `Some(None)` 清除。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct EndpointPatch {
    #[serde(default)]
    pub active_limit: Option<u32>,
    #[serde(default)]
    pub failover_hops: Option<u32>,
    #[serde(default)]
    pub upscale: Option<Vec<Vec<RouteTarget>>>,
    #[serde(default)]
    pub failover: Option<Option<RouteTarget>>,
}

/// 解析后的路由目标：端点全凭证 + 上游真实模型名（中继锁外使用的克隆体成员）。
#[derive(Clone, Debug)]
pub struct ResolvedTarget {
    pub endpoint_id: u32,
    pub url: String,
    /// 全 key（仅内存克隆体；view/log 面走 [`mask_apikey`]）。
    pub apikey: String,
    /// 发往上游的真实模型名。
    pub model: String,
}

/// 解析后的路由池（快照值形：全部成员已按存储内引用保证可解析）。
#[derive(Clone, Debug, Default)]
pub struct ResolvedPool {
    pub targets: Vec<ResolvedTarget>,
}

/// 存储时点快照（克隆体，供中继在锁外路由请求；routes 值含解析后目标池）。
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub endpoints: Vec<EndpointRule>,
    pub routes: BTreeMap<String, ResolvedPool>,
}

/// apikey 脱敏：长度 ≤8 → `"***"`；否则前 6 + `…` + 后 4（按字符计）。
pub fn mask_apikey(key: &str) -> String {
    let chars: Vec<char> = key.chars().collect();
    if chars.len() <= 8 {
        return "***".to_string();
    }
    let head: String = chars[..6].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}…{tail}")
}

/// apikey 含 HTTP 头值非法字符判据：任一字节 `b < 32 && b != b'\t'` 或 `b == 127`。
/// 与 http-1.5.0 `HeaderValue::from_shared` 的 `is_valid`（value.rs:563-565
/// `b >= 32 && b != 127 || b == b'\t'`）精确互补：只拒其必拒字节，≥0x80（UTF-8
/// 多字节 / obs-text）放行——宁可宽不可过严。F2 V-1：封死 relay 热路径
/// `Bearer {apikey}` 头构造 panic 的入口。
fn apikey_illegal(key: &str) -> bool {
    key.chars().any(|c| (c < ' ' && c != '\t') || c == '\u{7f}')
}

/// endpoint url 校验：必须 `http://` 或 `https://` 前缀。
fn check_url(url: &str) -> Result<(), String> {
    if url.starts_with("http://") || url.starts_with("https://") {
        Ok(())
    } else {
        Err("端点 URL 必须以 http:// 或 https:// 开头".to_string())
    }
}

/// Target 成员 model 非空判据（空/全空白 = 拒；文案含「非法」→ 控制面 400 分流）。
fn check_model(model: &str) -> Result<(), String> {
    if model.trim().is_empty() {
        Err("模型名不能为空（非法）".to_string())
    } else {
        Ok(())
    }
}

/// 升档组成员校验（update 入口）：端点存在 + model 非空。
fn check_upscale(groups: &[Vec<RouteTarget>], has: impl Fn(u32) -> bool) -> Result<(), String> {
    for g in groups {
        for t in g {
            if !has(t.endpoint) {
                return Err(format!("端点 {} 不存在", t.endpoint));
            }
            check_model(&t.model)?;
        }
    }
    Ok(())
}

/// openai 配置文件路径覆盖环境变量（仅此一路径，其余子系统位置不动）。
pub const CONFIG_ENV: &str = "ATLAS_OPENAI_CONFIG";

/// 配置路径决策的纯接缝（测试免 env 突变，edition 2024 `set_var` unsafe）：
/// 覆盖值 `Some` 且非空 → **原样采用**（不展开 `~`），父目录 best-effort 创建
/// （镜像 [`prelude::project_dir`] 语义，失败忽略）；`None`/空串 → 视为未设，
/// 回落 `project_dir()/openai.json`（与历史默认行为字节一致）。
fn resolve_config_path(override_env: Option<&std::ffi::OsStr>) -> PathBuf {
    match override_env {
        Some(v) if !v.is_empty() => {
            let path = PathBuf::from(v);
            if let Some(dir) = path.parent() {
                fs::create_dir_all(dir).ok();
            }
            path
        }
        _ => prelude::project_dir().join("openai.json"),
    }
}

/// 当前 openai 配置文件路径：[`CONFIG_ENV`] 环境变量覆盖，否则默认位置
/// `project_dir()/openai.json`。store 的 save/load_from 仍走持有路径，不受影响。
pub fn config_path() -> PathBuf {
    resolve_config_path(std::env::var_os(CONFIG_ENV).as_deref())
}

/// openai 配置注册表：端点 + 路由池 + openai.json v2 持久化（无锁，外层 RwLock 属装配）。
pub struct OpenaiStore {
    path: PathBuf,
    next_id: u32,
    endpoints: Vec<EndpointRule>,
    routes: BTreeMap<String, RoutePool>,
}

impl OpenaiStore {
    /// 空存储，绑定注入路径（测试/自定义位置用）。
    pub fn new_with_path(path: PathBuf) -> Self {
        Self {
            path,
            next_id: 1,
            endpoints: Vec::new(),
            routes: BTreeMap::new(),
        }
    }

    /// 从指定路径读 openai.json（v2）。缺失/损坏/version 非 2 → warn + 空表，
    /// **绝不改写或清空原文件**（v1 旧档 fail-soft 保真，不迁移）。
    /// - `next_id = max(文件全部端点 id)+1`（含被 skip 条目，下限 1），不落盘。
    /// - apikey 违头值字符集的端点逐条 skip + warn（[`apikey_illegal]，F2 V-1）。
    /// - 超范围数值字段 → warn + 该项默认、条目保留（执行指令 1）。
    /// - 悬空引用[指令8]：路由池/升档成员剔项（剔后池空 → 整条路由 skip）、
    ///   failover 指针置 null；全部 warn、文件保真。**此顺序（先筛端点、后检引用）
    ///   必须保持**（v1「load_from坏apikey端点skip」纪律沿袭）。
    pub fn load_from(path: PathBuf) -> Self {
        let mut st = Self::new_with_path(path.clone());
        let text = match fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                log::warn!("openai 配置 {} 不存在，以空表启动", path.display());
                return st;
            }
            Err(_) => {
                log::warn!("恢复失败: 配置文件损坏，已保留原文件");
                return st;
            }
        };
        let doc: FileDoc = match serde_json::from_str(&text) {
            Ok(d) => d,
            Err(_) => {
                log::warn!("恢复失败: 配置文件损坏，已保留原文件");
                return st;
            }
        };
        if doc.version != 2 {
            log::warn!(
                "openai 配置 version={:?} 非 2（v1 旧档不迁移），以空表启动，原文件保真",
                doc.version
            );
            return st;
        }
        // next_id 按全量文件端点计 max（坏条目/悬空引用同样不回收）。
        let mut max_id: u32 = 0;
        for e in &doc.endpoints {
            if e.id > max_id {
                max_id = e.id;
            }
        }
        st.next_id = max_id.saturating_add(1).max(1);
        // 端点域：坏 apikey skip；超范围数值 warn+默认、条目保留。
        for e in doc.endpoints {
            if apikey_illegal(&e.apikey) {
                log::warn!(
                    "openai 配置端点 {} apikey 含非法控制字符（HTTP 头值不允许），已跳过该条",
                    e.id
                );
                continue;
            }
            let active_limit = if e.active_limit < 0 {
                log::warn!(
                    "openai 配置端点 {} active_limit={} 超范围（<0），用默认 {DEFAULT_ACTIVE_LIMIT}，条目保留",
                    e.id, e.active_limit
                );
                DEFAULT_ACTIVE_LIMIT
            } else {
                e.active_limit.min(u32::MAX as i64) as u32
            };
            let failover_hops = if !(1..=16).contains(&e.failover_hops) {
                log::warn!(
                    "openai 配置端点 {} failover_hops={} 超范围（须 1..16），用默认 {DEFAULT_FAILOVER_HOPS}，条目保留",
                    e.id, e.failover_hops
                );
                DEFAULT_FAILOVER_HOPS
            } else {
                e.failover_hops as u32
            };
            st.endpoints.push(EndpointRule {
                id: e.id,
                url: e.url,
                apikey: e.apikey,
                active_limit,
                failover_hops,
                failover: e.failover,
                upscale: e.upscale,
            });
        }
        // 引用体检（端点集已定型后进行；id 集先行物化，避开 &mut 迭代的借用冲突）。
        // 升档成员悬空/空模型 → 剔该项。
        let ids: Vec<u32> = st.endpoints.iter().map(|x| x.id).collect();
        for e in &mut st.endpoints {
            let self_id = e.id;
            for group in &mut e.upscale {
                group.retain(|t| match ids.contains(&t.endpoint) {
                    true => match check_model(&t.model) {
                        Ok(()) => true,
                        Err(_) => {
                            log::warn!("openai 配置端点 {self_id} 升档成员模型名为空，已剔除该项");
                            false
                        }
                    },
                    false => {
                        log::warn!(
                            "openai 配置端点 {self_id} 升档成员引用不存在端点 {}，已剔除该项",
                            t.endpoint
                        );
                        false
                    }
                });
            }
        }
        // 容灾指针悬空/空模型 → 置 null（自指合法保留）。
        for e in &mut st.endpoints {
            let dangling = match &e.failover {
                Some(ptr) => {
                    if !ids.contains(&ptr.endpoint) {
                        log::warn!(
                            "openai 配置端点 {} 容灾指针引用不存在端点 {}，已置 null，条目保留",
                            e.id, ptr.endpoint
                        );
                        true
                    } else if check_model(&ptr.model).is_err() {
                        log::warn!(
                            "openai 配置端点 {} 容灾指针模型名为空，已置 null，条目保留",
                            e.id
                        );
                        true
                    } else {
                        false
                    }
                }
                None => false,
            };
            if dangling {
                e.failover = None;
            }
        }
        // 路由域：池成员悬空/空模型 → 剔项；剔后空池 → 整条路由 skip[指令8]。
        for (name, mut pool) in doc.routes {
            pool.targets.retain(|t| match st.endpoints.iter().any(|x| x.id == t.endpoint) {
                true => match check_model(&t.model) {
                    Ok(()) => true,
                    Err(_) => {
                        log::warn!("openai 配置路由 {name} 成员模型名为空，已剔除该项");
                        false
                    }
                },
                false => {
                    log::warn!(
                        "openai 配置路由 {name} 成员引用不存在端点 {}，已剔除该项",
                        t.endpoint
                    );
                    false
                }
            });
            if pool.targets.is_empty() {
                log::warn!("openai 配置路由 {name} 池为空（targets 缺失/空或成员全悬空），已跳过该条");
                continue;
            }
            st.routes.insert(name, pool);
        }
        st
    }

    /// 默认位置加载：`load_from(config_path())` —— `ATLAS_OPENAI_CONFIG` 单独覆盖，
    /// 否则 `project_dir()/openai.json`；启动 info 一行落点与来源。
    pub fn load_default() -> Self {
        let env = std::env::var_os(CONFIG_ENV);
        let path = resolve_config_path(env.as_deref());
        log::info!(
            "[openai] 配置文件: {} ({})",
            path.display(),
            if env.as_deref().is_some_and(|v| !v.is_empty()) {
                "覆盖"
            } else {
                "默认"
            }
        );
        Self::load_from(path)
    }

    fn has_endpoint(&self, id: u32) -> bool {
        self.endpoints.iter().any(|e| e.id == id)
    }

    fn view_of(rule: &EndpointRule) -> EndpointView {
        EndpointView {
            id: rule.id,
            url: rule.url.clone(),
            apikey: mask_apikey(&rule.apikey),
            active_limit: rule.active_limit,
            failover_hops: rule.failover_hops,
            failover: rule.failover.clone(),
            upscale: rule.upscale.clone(),
        }
    }

    /// 新增端点（v2 全字段形，控制面 POST /openai/endpoint/add 消费）：
    /// url 必须 http(s)://、apikey 非空且无头值非法字符；`None` 可选字段落默认
    /// （active_limit=3 / failover_hops=4 / upscale=[] / failover=null）。
    /// 引用校验与 [`Self::endpoint_update`] 同闸：`failover_hops` 越界 Err 含
    /// 「非法」（400 分流）；upscale/failover 成员引用端点必须已存在（Err 含
    /// 「不存在」→ 404 分流）、model 非空（新端点 id 尚未分配，自指在 add 面不可达）。
    /// id = next_id 分配（不落盘推导，见模块头）并落盘；返回脱敏视图。
    pub fn endpoint_add_full(
        &mut self,
        url: &str,
        apikey: &str,
        active_limit: Option<u32>,
        failover_hops: Option<u32>,
        failover: Option<RouteTarget>,
        upscale: Option<Vec<Vec<RouteTarget>>>,
    ) -> Result<EndpointView, String> {
        check_url(url)?;
        if apikey.trim().is_empty() {
            return Err("端点 apikey 不能为空".to_string());
        }
        // 文案含「非法」不含「不存在」→ 控制面 oai_err 恒落 400（F2 V-1 拒存）。
        if apikey_illegal(apikey) {
            return Err("端点 apikey 含非法控制字符（HTTP 头值不允许）".to_string());
        }
        if let Some(hops) = failover_hops
            && !(1..=16).contains(&hops)
        {
            return Err(format!("failover_hops={hops} 超范围（须 1..16，非法）"));
        }
        let upscale = upscale.unwrap_or_default();
        check_upscale(&upscale, |eid| self.has_endpoint(eid))?;
        if let Some(ptr) = &failover {
            if !self.has_endpoint(ptr.endpoint) {
                return Err(format!("端点 {} 不存在", ptr.endpoint));
            }
            check_model(&ptr.model)?;
        }
        let id = self.next_id;
        self.next_id = id.saturating_add(1);
        let rule = EndpointRule {
            id,
            url: url.to_string(),
            apikey: apikey.to_string(),
            active_limit: active_limit.unwrap_or(DEFAULT_ACTIVE_LIMIT),
            failover_hops: failover_hops.unwrap_or(DEFAULT_FAILOVER_HOPS),
            failover,
            upscale,
        };
        let view = Self::view_of(&rule);
        self.endpoints.push(rule);
        self.save();
        Ok(view)
    }

    /// 新增端点（最简形）：v2 新字段全走默认，等价
    /// `endpoint_add_full(url, apikey, None, None, None, None)`。
    pub fn endpoint_add(&mut self, url: &str, apikey: &str) -> Result<EndpointView, String> {
        self.endpoint_add_full(url, apikey, None, None, None, None)
    }

    /// 补丁端点（url/apikey 不可改，删除重加为已知限制）：
    /// - `active_limit: Some(v)` 直取（0=不限）；
    /// - `failover_hops: Some(v)` 须 1..=16，越界 Err 含「非法」（400 分流）；
    /// - `upscale: Some(gs)` 整组替换（`Some(vec![])` 清空）；成员端点必须存在
    ///   （Err 含「端点 {id} 不存在」→ 404 分流）、model 非空；
    /// - `failover: Some(Some(ptr))` 重指（指针自带 endpoint+model；自指合法；
    ///   悬空 Err 404、空模型 Err 400）/ `Some(None)` 清除。
    ///
    /// 不存在 → Err「端点不存在」；成功 → 脱敏视图 + 落盘。
    pub fn endpoint_update(&mut self, id: u32, patch: &EndpointPatch) -> Result<EndpointView, String> {
        let Some(idx) = self.endpoints.iter().position(|e| e.id == id) else {
            return Err("端点不存在".to_string());
        };
        if let Some(hops) = patch.failover_hops
            && !(1..=16).contains(&hops)
        {
            return Err(format!("failover_hops={hops} 超范围（须 1..16，非法）"));
        }
        if let Some(groups) = &patch.upscale {
            check_upscale(groups, |eid| self.has_endpoint(eid))?;
        }
        if let Some(Some(ptr)) = &patch.failover {
            if !self.has_endpoint(ptr.endpoint) {
                return Err(format!("端点 {} 不存在", ptr.endpoint));
            }
            check_model(&ptr.model)?;
        }
        let rule = &mut self.endpoints[idx];
        if let Some(limit) = patch.active_limit {
            rule.active_limit = limit;
        }
        if let Some(hops) = patch.failover_hops {
            rule.failover_hops = hops;
        }
        if let Some(groups) = patch.upscale.clone() {
            rule.upscale = groups;
        }
        if let Some(failover) = patch.failover.clone() {
            rule.failover = failover;
        }
        let view = Self::view_of(&self.endpoints[idx]);
        self.save();
        Ok(view)
    }

    /// 删除端点（v2 引用闸）：被路由池成员、任一端点 upscale 成员、任一端点
    /// failover 指针引用 → Err 中文（列全部引用方：路由名/升档@端点/容灾@端点），
    /// 不级联清理；不存在 → Err；成功 → 被删端点的脱敏视图 + 落盘。
    pub fn endpoint_remove(&mut self, id: u32) -> Result<EndpointView, String> {
        let mut parts: Vec<String> = Vec::new();
        let routes: Vec<String> = self
            .routes
            .iter()
            .filter(|(_, p)| p.targets.iter().any(|t| t.endpoint == id))
            .map(|(n, _)| n.clone())
            .collect();
        if !routes.is_empty() {
            parts.push(format!("路由 {}", routes.join("、")));
        }
        let upscale: Vec<String> = self
            .endpoints
            .iter()
            .filter(|e| e.upscale.iter().flatten().any(|t| t.endpoint == id))
            .map(|e| format!("升档@端点{}", e.id))
            .collect();
        let failover: Vec<String> = self
            .endpoints
            .iter()
            .filter(|e| e.failover.as_ref().is_some_and(|f| f.endpoint == id))
            .map(|e| format!("容灾@端点{}", e.id))
            .collect();
        parts.extend(upscale);
        parts.extend(failover);
        if !parts.is_empty() {
            return Err(format!("端点 {id} 正被引用，无法删除：{}", parts.join("；")));
        }
        let Some(idx) = self.endpoints.iter().position(|e| e.id == id) else {
            return Err("端点不存在".to_string());
        };
        let rule = self.endpoints.remove(idx);
        self.save();
        Ok(Self::view_of(&rule))
    }

    /// 新增路由（v2 整池）：重名 / 空池（含 targets 缺失）/ 未知端点 / model 空
    /// → Err 中文（空池文案含「非法」→ 400；未知端点含「不存在」→ 404）；
    /// 成功登记并落盘。
    pub fn route_add(&mut self, name: &str, targets: Vec<RouteTarget>) -> Result<RoutePool, String> {
        if self.routes.contains_key(name) {
            return Err(format!("路由 {name} 已存在"));
        }
        if targets.is_empty() {
            return Err("路由池不能为空（targets 缺失或为空，非法）".to_string());
        }
        for t in &targets {
            if !self.has_endpoint(t.endpoint) {
                return Err(format!("端点 {} 不存在", t.endpoint));
            }
            check_model(&t.model)?;
        }
        let pool = RoutePool { targets };
        self.routes.insert(name.to_string(), pool.clone());
        self.save();
        Ok(pool)
    }

    /// 更新路由（控制面 POST /openai/route/update）：改名 + 整池替换，两字段皆
    /// `None` = 空补丁成功（不改不动盘）。
    /// - 原名不存在 → Err「路由 X 不存在」（404 分流）；
    /// - `new_name` 与现存他路由重名 → Err「已存在」（400）；`new_name` == 原名或
    ///   空串 → 视作不改名（空串只走 targets 路径；全空白亦不改名）；
    /// - `targets: Some(..)` 整池替换（空池 Err「非法」、悬空端点 Err「不存在」、
    ///   空模型 Err——与 route_add 同闸）；`None` = 池保持；
    /// - 改名 = remove 旧键 + insert 新键。**双键写入非原子可容忍**（决议账）：
    ///   两步在同一 `&mut self`（外层 RwLock 写锁）内完成，读者不见中间态；
    ///   BTreeMap 键序变化导致落盘字节序变化为预期行为。
    pub fn route_update(
        &mut self,
        name: &str,
        new_name: Option<&str>,
        targets: Option<Vec<RouteTarget>>,
    ) -> Result<(), String> {
        if !self.routes.contains_key(name) {
            return Err(format!("路由 {name} 不存在"));
        }
        if let Some(new) = new_name
            && new.trim() != name
            && !new.trim().is_empty()
            && self.routes.contains_key(new.trim())
        // 查重对 trim 后键比对（与下方 insert 的 new.trim() 同形）：带 padding 的
        // 改名（" b "）对既存路由 "b" 必拒「已存在」，不得静默覆写对方池。
        {
            return Err(format!("路由 {new} 已存在"));
        }
        let pool = match targets {
            Some(targets) => {
                if targets.is_empty() {
                    return Err("路由池不能为空（targets 为空，非法）".to_string());
                }
                for t in &targets {
                    if !self.has_endpoint(t.endpoint) {
                        return Err(format!("端点 {} 不存在", t.endpoint));
                    }
                    check_model(&t.model)?;
                }
                RoutePool { targets }
            }
            None => self.routes[name].clone(),
        };
        match new_name {
            Some(new) if new.trim() != name && !new.trim().is_empty() => {
                self.routes.remove(name);
                self.routes.insert(new.trim().to_string(), pool);
            }
            _ => {
                self.routes.insert(name.to_string(), pool);
            }
        }
        self.save();
        Ok(())
    }

    /// 删除路由：不存在 → false；移除 → true + 落盘。
    pub fn route_remove(&mut self, name: &str) -> bool {
        if self.routes.remove(name).is_none() {
            return false;
        }
        self.save();
        true
    }

    /// 脱敏配置视图：apikey 恒经 [`mask_apikey`]，全 key 不入视图；
    /// routes 值 v2 形 `{"targets":[..]}`。
    pub fn view(&self) -> StoreView {
        StoreView {
            endpoints: self.endpoints.iter().map(Self::view_of).collect(),
            routes: self.routes.clone(),
        }
    }

    /// 克隆体快照：routes 值解析为 [`ResolvedPool`]（每成员端点 url/apikey 全凭证 +
    /// 上游真实模型），供中继锁外使用。存储内部引用保证可解析，`filter_map`
    /// 仅作纵深防御。
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            endpoints: self.endpoints.clone(),
            routes: self
                .routes
                .iter()
                .map(|(name, pool)| {
                    let targets = pool
                        .targets
                        .iter()
                        .filter_map(|t| {
                            self.endpoints.iter().find(|e| e.id == t.endpoint).map(|e| ResolvedTarget {
                                endpoint_id: e.id,
                                url: e.url.clone(),
                                apikey: e.apikey.clone(),
                                model: t.model.clone(),
                            })
                        })
                        .collect();
                    (name.clone(), ResolvedPool { targets })
                })
                .collect(),
        }
    }

    /// 原子落盘：serde（紧凑形，routes 键字典序）→ `{path}.tmp` → `rename`。
    /// 失败仅告警（内存登记不回滚）。`next_id` 不落盘（装载时 max(id)+1 推导）。
    fn save(&self) {
        let doc = FileDoc {
            version: 2,
            endpoints: self
                .endpoints
                .iter()
                .map(|e| RawEndpoint {
                    id: e.id,
                    url: e.url.clone(),
                    apikey: e.apikey.clone(),
                    active_limit: e.active_limit as i64,
                    failover_hops: e.failover_hops as i64,
                    failover: e.failover.clone(),
                    upscale: e.upscale.clone(),
                })
                .collect(),
            routes: self.routes.clone(),
        };
        let json = match serde_json::to_string(&doc) {
            Ok(j) => j,
            Err(e) => {
                log::warn!("openai 配置序列化失败: {e}");
                return;
            }
        };
        let tmp = PathBuf::from(format!("{}.tmp", self.path.display()));
        if let Err(e) = fs::write(&tmp, json).and_then(|_| fs::rename(&tmp, &self.path)) {
            log::warn!("openai 配置落盘失败: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    /// 注入路径（绝不触碰真实 openai.json）。
    fn selftest_path(tag: &str) -> PathBuf {
        prelude::project_dir().join(format!("openai_selftest_{tag}.json"))
    }

    fn digest(bytes: &[u8]) -> u64 {
        let mut h = DefaultHasher::new();
        bytes.hash(&mut h);
        h.finish()
    }

    fn sample_key_20() -> String {
        "sk-abcdefghij1234567890".to_string() // 23 字符，前6=sk-abc 后4=7890
    }

    fn target(endpoint: u32, model: &str) -> RouteTarget {
        RouteTarget { endpoint, model: model.to_string() }
    }

    /// v2 合法端点条目片段（缺省字段全默认形）。
    fn ep(id: u32, url: &str) -> String {
        format!(r#"{{"id":{id},"url":"{url}","apikey":"kkkkkkkkkk"}}"#)
    }

    #[test]
    fn 配置路径_未设覆盖回落默认位置() {
        assert_eq!(
            resolve_config_path(None),
            prelude::project_dir().join("openai.json"),
            "未设覆盖时须与历史默认位置逐字节一致"
        );
    }

    #[test]
    fn 配置路径_覆盖原样采用且父目录尽力创建() {
        // 路径收在项目目录内（selftest 域），跑完清目录零残留。
        let dir = prelude::project_dir().join("openai_selftest_dir_envcfg");
        let path = dir.join("cfg.json");
        fs::remove_dir_all(&dir).ok();
        assert_eq!(
            resolve_config_path(Some(path.as_os_str())),
            path,
            "覆盖路径须原样采用（不展开、不改写）"
        );
        assert!(dir.exists(), "覆盖路径的父目录须 best-effort 创建");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn 配置路径_空串覆盖视作未设() {
        assert_eq!(
            resolve_config_path(Some(std::ffi::OsStr::new(""))),
            prelude::project_dir().join("openai.json"),
            "空串 env 须回落默认位置"
        );
    }

    #[test]
    fn 缺档起空表_且不创建文件() {
        let path = selftest_path("missing");
        fs::remove_file(&path).ok();
        let st = OpenaiStore::load_from(path.clone());
        let v = st.view();
        assert!(v.endpoints.is_empty() && v.routes.is_empty(), "缺档须空表启动");
        assert!(!path.exists(), "load 不得创建/改写文件");
        fs::remove_file(&path).ok();
    }

    #[test]
    fn qa_损坏档保真_摘要打印比对() {
        // 真面 QA：写损坏档 → load_from → 前后 sha 摘要（DefaultHasher，仓内无 sha 依赖）
        // + 字节恒等双重断言，原始字节永不改写。
        let path = selftest_path("qa_corrupt");
        let bytes: &[u8] = b"{ not-json \x00\xff\xfe broken";
        fs::write(&path, bytes).expect("写入手 craft");
        let before = digest(bytes);
        let st = OpenaiStore::load_from(path.clone());
        let after_raw = fs::read(&path).expect("文件仍在");
        let after = digest(&after_raw);
        println!(
            "[QA] openai.json 损坏保真: 前摘要={before:#018x} 后摘要={after:#018x} \
             字节恒等={}",
            after_raw.as_slice() == bytes
        );
        assert!(st.view().endpoints.is_empty(), "损坏须空表启动");
        assert_eq!(before, after, "前后 sha 摘要必须相等");
        assert_eq!(after_raw.as_slice(), bytes, "不得改写原文件");
        fs::remove_file(&path).ok();
    }

    #[test]
    fn 损坏形态_截断与错类型与缺version均保真() {
        let path = selftest_path("corrupt");
        for raw in [
            r#"{"version":2,"endpoints":[{"id":1,"url""#, // 截断
            r#"{"version":"two","endpoints":[],"routes":{}}"#, // version 错类型
            r#"{"endpoints":[],"routes":{}}"#,             // 缺 version 整档拒
            r#"{"version":2,"endpoints":[{"url":"http://a/","apikey":"k"}],"routes":{}}"#, // 端点缺 id → 整档 fail-soft
        ] {
            fs::write(&path, raw).expect("写入手 craft");
            let st = OpenaiStore::load_from(path.clone());
            assert!(st.view().endpoints.is_empty(), "损坏变体须空表: {raw}");
            assert_eq!(
                fs::read_to_string(&path).unwrap(),
                raw,
                "损坏变体不得改写原文件: {raw}"
            );
        }
        fs::remove_file(&path).ok();
    }

    #[test]
    fn v1旧档拒读保真_字节恒等不迁移() {
        // IS-5：v1 旧档（next_id + modelnames + 单目标路由）→ warn + 空表 + 字节保真。
        let path = selftest_path("v1_legacy");
        let raw = r#"{"next_id":2,"endpoints":[{"id":1,"url":"http://a/","apikey":"kkkkkkkkkk","modelnames":["m"]}],"routes":{"a":{"endpoint":1,"model":"m"}}}"#;
        fs::write(&path, raw).expect("写入手 craft（v1 形）");
        let st = OpenaiStore::load_from(path.clone());
        assert!(st.view().endpoints.is_empty() && st.view().routes.is_empty(), "v1 旧档须空表启动");
        assert_eq!(fs::read_to_string(&path).unwrap(), raw, "v1 旧档字节保真（不迁移不改写）");
        // 显式 version:1 同路（读得出、非 2 即拒）。
        let raw1 = r#"{"version":1,"endpoints":[],"routes":{}}"#;
        fs::write(&path, raw1).expect("craft version:1 档");
        let st = OpenaiStore::load_from(path.clone());
        assert!(st.view().endpoints.is_empty() && st.view().routes.is_empty(), "version=1 须空表");
        assert_eq!(fs::read_to_string(&path).unwrap(), raw1, "version=1 档字节保真");
        fs::remove_file(&path).ok();
    }

    #[test]
    fn 损坏后CRUD仍可写新档() {
        let path = selftest_path("corrupt_then_add");
        fs::write(&path, b"{}}").expect("写入损坏档");
        let mut st = OpenaiStore::load_from(path.clone());
        let e = st
            .endpoint_add("https://api.example.com/v1", "k-12345678901234")
            .expect("损坏后 add 仍可用");
        assert_eq!(e.id, 1, "空表 next_id 从 1 起");
        // v2 新字段走默认。
        assert_eq!((e.active_limit, e.failover_hops, e.failover, e.upscale.len()), (3, 4, None, 0));
        let st2 = OpenaiStore::load_from(path.clone());
        assert_eq!(st2.view().endpoints.len(), 1, "新档合法可重载");
        fs::remove_file(&path).ok();
    }

    #[test]
    fn v2往返字节稳态_落盘重载再落盘恒等() {
        let path = selftest_path("roundtrip");
        let raw = r#"{"version":2,"endpoints":[{"id":2,"url":"http://a/","apikey":"kkkkkkkkkk","active_limit":5,"failover_hops":9,"failover":{"endpoint":1,"model":"fb"},"upscale":[[{"endpoint":1,"model":"pro"}],[]]},{"id":1,"url":"https://b/","apikey":"llllllllll"}],"routes":{"z":{"targets":[{"endpoint":1,"model":"m1"},{"endpoint":2,"model":"m2"}]},"a":{"targets":[{"endpoint":2,"model":"x"}]}}}"#;
        fs::write(&path, raw).expect("写入手 craft（v2 全字段）");
        let st = OpenaiStore::load_from(path.clone());
        assert_eq!(st.view().endpoints.len(), 2);
        assert_eq!(st.view().routes.len(), 2);
        st.save();
        let first = fs::read_to_string(&path).unwrap();
        let st2 = OpenaiStore::load_from(path.clone());
        st2.save();
        let second = fs::read_to_string(&path).unwrap();
        assert_eq!(first, second, "v2 往返必须字节稳态: {first} vs {second}");
        // 落盘形无 next_id、version 恒 2、routes 键字典序（a 在 z 前）。
        assert!(!first.contains("next_id"), "next_id 不落盘: {first}");
        assert!(first.starts_with(r#"{"version":2,"endpoints":["#), "v2 头形: {first}");
        assert!(first.find(r#""a""#) < first.find(r#""z""#), "routes 键字典序: {first}");
        fs::remove_file(&path).ok();
    }

    #[test]
    fn 未知字段宽容装载() {
        let path = selftest_path("unknown_fields");
        let raw = r#"{"version":2,"future":"tolerate","endpoints":[{"id":1,"url":"http://a/","apikey":"kkkkkkkkkk","zzz":true}],"routes":{"r":{"targets":[{"endpoint":1,"model":"m","note":"x"}],"extra":0}}}"#;
        fs::write(&path, raw).expect("craft 含未知字段档");
        let st = OpenaiStore::load_from(path.clone());
        assert_eq!(st.view().endpoints.len(), 1, "未知字段不得炸档");
        assert_eq!(st.view().routes.len(), 1);
        fs::remove_file(&path).ok();
    }

    #[test]
    fn targets缺失或空池路由拒载_文件保真() {
        let path = selftest_path("empty_pool");
        let raw = r#"{"version":2,"endpoints":[{"id":1,"url":"http://a/","apikey":"kkkkkkkkkk"}],"routes":{"no_targets":{},"empty_targets":{"targets":[]},"good":{"targets":[{"endpoint":1,"model":"m"}]}}}"#;
        fs::write(&path, raw).expect("写入手 craft");
        let st = OpenaiStore::load_from(path.clone());
        let v = st.view();
        assert_eq!(v.routes.len(), 1, "targets 缺失/空池逐条 skip，合法保留");
        assert!(v.routes.contains_key("good"));
        assert_eq!(fs::read_to_string(&path).unwrap(), raw, "skip 不改写原文件");
        fs::remove_file(&path).ok();
    }

    #[test]
    fn 悬空池成员剔项_其余成员与路由保留() {
        let path = selftest_path("dangling_pool");
        let raw = r#"{"version":2,"endpoints":[{"id":1,"url":"http://a/","apikey":"kkkkkkkkkk"}],"routes":{"r":{"targets":[{"endpoint":1,"model":"keep"},{"endpoint":404,"model":"drop"}]}}}"#;
        fs::write(&path, raw).expect("写入手 craft");
        let st = OpenaiStore::load_from(path.clone());
        let v = st.view();
        assert_eq!(v.routes.len(), 1);
        assert_eq!(v.routes["r"].targets.len(), 1, "悬空成员剔项、好成员保留");
        assert_eq!(v.routes["r"].targets[0].model, "keep");
        assert_eq!(fs::read_to_string(&path).unwrap(), raw, "剔项不改写原文件");
        fs::remove_file(&path).ok();
    }

    #[test]
    fn 悬空升档成员剔项_端点条目保留() {
        let path = selftest_path("dangling_upscale");
        let raw = r#"{"version":2,"endpoints":[{"id":1,"url":"http://a/","apikey":"kkkkkkkkkk","upscale":[[{"endpoint":1,"model":"pro"},{"endpoint":404,"model":"flash"}]]}],"routes":{}}"#;
        fs::write(&path, raw).expect("写入手 craft");
        let st = OpenaiStore::load_from(path.clone());
        let v = st.view();
        assert_eq!(v.endpoints.len(), 1, "悬空升档成员只剔项、端点保留");
        assert_eq!(v.endpoints[0].upscale.len(), 1);
        assert_eq!(v.endpoints[0].upscale[0].len(), 1, "悬空成员已剔除");
        assert_eq!(v.endpoints[0].upscale[0][0].model, "pro");
        assert_eq!(fs::read_to_string(&path).unwrap(), raw);
        fs::remove_file(&path).ok();
    }

    #[test]
    fn 悬空容灾指针置null_条目保留_自指容灾装载合法() {
        let path = selftest_path("dangling_failover");
        let raw = r#"{"version":2,"endpoints":[{"id":1,"url":"http://a/","apikey":"kkkkkkkkkk","failover":{"endpoint":999,"model":"fb"}},{"id":2,"url":"http://b/","apikey":"kkkkkkkkkk","failover":{"endpoint":2,"model":"fb"}}],"routes":{}}"#;
        fs::write(&path, raw).expect("写入手 craft（id1 悬空容灾、id2 自指容灾）");
        let st = OpenaiStore::load_from(path.clone());
        let v = st.view();
        assert_eq!(v.endpoints.len(), 2, "悬空 failover 只置 null、条目保留");
        assert_eq!(v.endpoints[0].failover, None, "悬空指针置 null");
        assert_eq!(v.endpoints[1].failover, Some(target(2, "fb")), "自指容灾合法装载（指针自带 model）");
        assert_eq!(fs::read_to_string(&path).unwrap(), raw);
        fs::remove_file(&path).ok();
    }

    #[test]
    fn 剔后池空整条路由skip_指令8() {
        let path = selftest_path("pool_emptied");
        let raw = r#"{"version":2,"endpoints":[{"id":1,"url":"http://a/","apikey":"kkkkkkkkkk"}],"routes":{"all_dangling":{"targets":[{"endpoint":404,"model":"m"}]},"good":{"targets":[{"endpoint":1,"model":"m"}]}}}"#;
        fs::write(&path, raw).expect("写入手 craft");
        let st = OpenaiStore::load_from(path.clone());
        let v = st.view();
        assert_eq!(v.routes.len(), 1, "成员全悬空 → 整条路由 skip[指令8]");
        assert!(v.routes.contains_key("good") && !v.routes.contains_key("all_dangling"));
        assert_eq!(fs::read_to_string(&path).unwrap(), raw);
        fs::remove_file(&path).ok();
    }

    #[test]
    fn 超范围failover_hops用默认4条目保留() {
        let path = selftest_path("hops_range");
        let raw = r#"{"version":2,"endpoints":[{"id":1,"url":"http://a/","apikey":"kkkkkkkkkk","failover_hops":0},{"id":2,"url":"http://b/","apikey":"kkkkkkkkkk","failover_hops":17},{"id":3,"url":"http://c/","apikey":"kkkkkkkkkk","failover_hops":-3},{"id":4,"url":"http://d/","apikey":"kkkkkkkkkk","failover_hops":16}],"routes":{}}"#;
        fs::write(&path, raw).expect("写入手 craft");
        let st = OpenaiStore::load_from(path.clone());
        let v = st.view();
        assert_eq!(v.endpoints.len(), 4, "超范围条目保留");
        assert_eq!(v.endpoints[0].failover_hops, 4, "0 → 默认 4");
        assert_eq!(v.endpoints[1].failover_hops, 4, "17 → 默认 4");
        assert_eq!(v.endpoints[2].failover_hops, 4, "-3 → 默认 4");
        assert_eq!(v.endpoints[3].failover_hops, 16, "16 边界合法");
        fs::remove_file(&path).ok();
    }

    #[test]
    fn 负active_limit用默认3_零合法保留() {
        let path = selftest_path("limit_neg");
        let raw = r#"{"version":2,"endpoints":[{"id":1,"url":"http://a/","apikey":"kkkkkkkkkk","active_limit":-1},{"id":2,"url":"http://b/","apikey":"kkkkkkkkkk","active_limit":0}],"routes":{}}"#;
        fs::write(&path, raw).expect("写入手 craft");
        let st = OpenaiStore::load_from(path.clone());
        let v = st.view();
        assert_eq!(v.endpoints.len(), 2, "超范围条目保留");
        assert_eq!(v.endpoints[0].active_limit, 3, "-1 → 默认 3（执行指令 1）");
        assert_eq!(v.endpoints[1].active_limit, 0, "0 本身合法（不限）");
        fs::remove_file(&path).ok();
    }

    #[test]
    fn endpoint_add校验三式() {
        let path = selftest_path("add_check");
        fs::remove_file(&path).ok();
        let mut st = OpenaiStore::load_from(path.clone());
        match st.endpoint_add("ftp://x/", "key") {
            Err(e) => assert!(e.contains("http://"), "非 http(s) 前缀拒: {e}"),
            Ok(_) => panic!("非 http(s) 前缀须拒"),
        }
        match st.endpoint_add("https://x/", "   ") {
            Err(e) => assert!(e.contains("apikey"), "空 apikey 拒: {e}"),
            Ok(_) => panic!("空 apikey 须拒"),
        }
        let ok = st
            .endpoint_add("http://x/", &sample_key_20())
            .expect("合法 add");
        assert_eq!(ok.id, 1);
        assert_eq!(ok.apikey, "sk-abc…7890", "add 回显恒脱敏");
        assert_eq!(fs::read_to_string(&path).unwrap().matches(r#""id":1"#).count(), 1);
        fs::remove_file(&path).ok();
    }

    #[test]
    fn endpoint_add拒含控制符apikey_错误中文且走400分流() {
        // F2 V-1 用例①：含 LF 及全体 HTTP 头值必拒字节 → Err；文案含「非法」不含
        // 「不存在」（api.rs oai_err 按此分流，本错误须落 400 而非 404）。
        let path = selftest_path("add_ctrl");
        fs::remove_file(&path).ok();
        let mut st = OpenaiStore::load_from(path.clone());
        for bad in ["a\nb", "a\rb", "a\u{0}b", "a\u{1}b", "a\u{1f}b", "a\u{7f}b"] {
            match st.endpoint_add("http://x/", bad) {
                Err(e) => {
                    assert!(e.contains("非法"), "文案须含「非法」: {bad:?} → {e}");
                    assert!(!e.contains("不存在"), "不得触发 404 分流: {e}");
                    assert!(
                        e.chars().any(|c| (0x4e00..=0x9fff).contains(&(c as u32))),
                        "文案须中文: {e}"
                    );
                }
                Ok(v) => panic!("含控制符 apikey 须拒: {bad:?} → {v:?}"),
            }
        }
        assert!(st.view().endpoints.is_empty(), "拒存不动表");
        assert!(!path.exists(), "拒存不落盘不建文件");
        // 判据方向核验（宁可宽不过严）：\t 头值合法、≥0x80 UTF-8 放行。
        st.endpoint_add("http://x/", "sk-a\tb")
            .expect("TAB 为合法头值字节，放行");
        st.endpoint_add("http://x/", "sk-中文密钥-key")
            .expect("≥0x80 UTF-8 放行");
        fs::remove_file(&path).ok();
    }

    #[test]
    fn endpoint_add拒尾行粘贴形key_尾换行即毒() {
        // F2 V-1 用例②：操作员粘贴含尾行键 "sk-x\n"（非空、trim 只用于判空）同样拒。
        let path = selftest_path("add_trailing_nl");
        fs::remove_file(&path).ok();
        let mut st = OpenaiStore::load_from(path.clone());
        match st.endpoint_add("http://x/", "sk-x\n") {
            Err(e) => assert!(e.contains("apikey") && e.contains("非法"), "{e}"),
            Ok(v) => panic!("尾行粘贴形须拒: {v:?}"),
        }
        st.endpoint_add("http://x/", "sk-x").expect("同键去尾换行即合法");
        fs::remove_file(&path).ok();
    }

    #[test]
    fn load_from坏apikey端点skip_引用体检随之清除_文件保真() {
        // F2 V-1 用例③（第二入口：手编 openai.json）：坏端点 warn+skip、好端点照常
        // 装载；指向被跳端点的路由成员由引用体检剔项、整池悬空路由随之 skip（先筛
        // 端点、后检引用的顺序即本用例所证）；文件永不因校验改写。
        let path = selftest_path("load_bad_key");
        let raw = r#"{"version":2,"endpoints":[{"id":1,"url":"http://a/","apikey":"kkkkkkkkkk"},{"id":2,"url":"http://b/","apikey":"sk\u0001bad"}],"routes":{"good":{"targets":[{"endpoint":1,"model":"m"}]},"orphan":{"targets":[{"endpoint":2,"model":"m"}]}}}"#;
        fs::write(&path, raw).expect("写入手 craft（id2 apikey 含 SOH 控制符）");
        let mut st = OpenaiStore::load_from(path.clone());
        let v = st.view();
        assert_eq!(v.endpoints.len(), 1, "坏端点 skip、好端点在表");
        assert_eq!(v.endpoints[0].id, 1);
        assert_eq!(v.routes.len(), 1, "指向被跳端点的路由须被引用体检清除");
        assert!(v.routes.contains_key("good") && !v.routes.contains_key("orphan"));
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            raw,
            "load 校验 skip 不改写原文件（T1 保真决议）"
        );
        let e = st.endpoint_add("http://c/", "kk").expect("skip 后 CRUD 正常");
        assert_eq!(e.id, 3, "next_id 按全量文件端点计 max，坏条目 id 不回收");
        fs::remove_file(&path).ok();
    }

    #[test]
    fn endpoint_remove被路由引用拒除含路由名_清引用后可删() {
        let path = selftest_path("rm_ref");
        fs::remove_file(&path).ok();
        let mut st = OpenaiStore::load_from(path.clone());
        let e = st
            .endpoint_add("https://api.x/v1", &sample_key_20())
            .expect("add");
        st.route_add("gpt-pro", vec![target(e.id, "real-a")]).expect("r1");
        st.route_add("embed", vec![target(e.id, "real-b")]).expect("r2");
        match st.endpoint_remove(e.id) {
            Err(err) => {
                assert!(err.contains("gpt-pro") && err.contains("embed"), "拒除错误须列引用路由名: {err}");
                assert!(err.contains("正被引用"), "统一引用闸文案: {err}");
            }
            Ok(_) => panic!("被引用端点不得删除"),
        }
        assert_eq!(st.view().endpoints.len(), 1, "拒除不动存储");
        assert!(st.route_remove("gpt-pro"));
        assert!(st.route_remove("embed"));
        let gone = st.endpoint_remove(e.id).expect("清引用后可删");
        assert_eq!(gone.apikey, "sk-abc…7890", "删除回显同样脱敏");
        match st.endpoint_remove(e.id) {
            Err(err) => assert!(err.contains("不存在"), "重复删除报不存在: {err}"),
            Ok(_) => panic!("重复删除须 Err"),
        }
        fs::remove_file(&path).ok();
    }

    #[test]
    fn endpoint_remove被升档引用拒除_错误列升档引用方() {
        let path = selftest_path("rm_upscale");
        fs::remove_file(&path).ok();
        let mut st = OpenaiStore::load_from(path.clone());
        let base = st.endpoint_add("http://base/", "kkkkkkkkkk").expect("base");
        let hi = st.endpoint_add("http://hi/", "kkkkkkkkkk").expect("hi");
        st.endpoint_update(
            base.id,
            &EndpointPatch { upscale: Some(vec![vec![target(hi.id, "pro")]]), ..Default::default() },
        )
        .expect("patch upscale");
        match st.endpoint_remove(hi.id) {
            Err(err) => {
                assert!(err.contains(&format!("升档@端点{}", base.id)), "错误须列升档引用方: {err}");
            }
            Ok(_) => panic!("被升档引用端点不得删除"),
        }
        st.endpoint_update(base.id, &EndpointPatch { upscale: Some(vec![]), ..Default::default() })
            .expect("清空升档组");
        st.endpoint_remove(hi.id).expect("清引用后可删");
        fs::remove_file(&path).ok();
    }

    #[test]
    fn endpoint_remove被容灾引用拒除_错误列容灾引用方_自指亦闸() {
        let path = selftest_path("rm_failover");
        fs::remove_file(&path).ok();
        let mut st = OpenaiStore::load_from(path.clone());
        let a = st.endpoint_add("http://a/", "kkkkkkkkkk").expect("a");
        let b = st.endpoint_add("http://b/", "kkkkkkkkkk").expect("b");
        st.endpoint_update(a.id, &EndpointPatch { failover: Some(Some(target(b.id, "fb"))), ..Default::default() })
            .expect("a→b 容灾");
        match st.endpoint_remove(b.id) {
            Err(err) => assert!(err.contains(&format!("容灾@端点{}", a.id)), "错误须列容灾引用方: {err}"),
            Ok(_) => panic!("被容灾引用端点不得删除"),
        }
        // b 再加自指容灾（b→b 与 a→b 并存）：b 被两条指针引用，错误列全引用方。
        st.endpoint_update(b.id, &EndpointPatch { failover: Some(Some(target(b.id, "fb"))), ..Default::default() })
            .expect("b 自指容灾（覆写 a 指向后另立）");
        match st.endpoint_remove(b.id) {
            Err(err) => {
                assert!(err.contains(&format!("容灾@端点{}", b.id)), "自指亦闸（b→b）: {err}");
            }
            Ok(_) => panic!("自指容灾端点不得删除"),
        }
        // a 未被任何引用方指向（出向指针不拦自身删除）→ 可删；随后 b 仍被自指拦。
        st.endpoint_remove(a.id).expect("出向指针不拦自身，a 可删");
        match st.endpoint_remove(b.id) {
            Err(err) => assert!(err.contains(&format!("容灾@端点{}", b.id)), "自指仍在闸: {err}"),
            Ok(_) => panic!("b 自指未清不得删除"),
        }
        st.endpoint_update(b.id, &EndpointPatch { failover: Some(None), ..Default::default() })
            .expect("清除 b 自指指针");
        st.endpoint_remove(b.id).expect("清指针后可删");
        fs::remove_file(&path).ok();
    }

    #[test]
    fn route_add重名与空池与未知端点与空模型各拒一式() {
        let path = selftest_path("route_check");
        fs::remove_file(&path).ok();
        let mut st = OpenaiStore::load_from(path.clone());
        let e = st.endpoint_add("https://api.x/v1", "kkkkkkkkkk").expect("add");
        st.route_add("dup", vec![target(e.id, "m")]).expect("首条");
        match st.route_add("dup", vec![target(e.id, "m2")]) {
            Err(err) => assert!(err.contains("dup"), "重名错误含路由名: {err}"),
            Ok(_) => panic!("重名须拒"),
        }
        match st.route_add("empty", vec![]) {
            Err(err) => assert!(err.contains("非法") && !err.contains("不存在"), "空池 400 分流: {err}"),
            Ok(_) => panic!("空池须拒"),
        }
        match st.route_add("new", vec![target(e.id + 41, "m")]) {
            Err(err) => assert!(err.contains("端点"), "未知端点拒: {err}"),
            Ok(_) => panic!("未知端点须拒"),
        }
        match st.route_add("new", vec![target(e.id, "  ")]) {
            Err(err) => assert!(err.contains("模型"), "空模型拒: {err}"),
            Ok(_) => panic!("空模型须拒"),
        }
        assert_eq!(st.view().routes.len(), 1, "四拒之后仅首条在表");
        assert!(!st.route_remove("no-such"), "route_remove 不存在 → false");
        fs::remove_file(&path).ok();
    }

    #[test]
    fn route_add多成员池落盘可重载() {
        let path = selftest_path("route_pool");
        fs::remove_file(&path).ok();
        let mut st = OpenaiStore::load_from(path.clone());
        let a = st.endpoint_add("http://a/", "kkkkkkkkkk").expect("a");
        let b = st.endpoint_add("http://b/", "kkkkkkkkkk").expect("b");
        let pool = st
            .route_add("pool", vec![target(a.id, "m-a"), target(b.id, "m-b")])
            .expect("多成员池");
        assert_eq!(pool.targets.len(), 2);
        let st2 = OpenaiStore::load_from(path.clone());
        assert_eq!(st2.view().routes["pool"].targets.len(), 2, "多成员池落盘可重载");
        let snap = st2.snapshot();
        let p = &snap.routes["pool"];
        assert_eq!(p.targets.len(), 2, "快照解析全成员");
        assert_eq!((p.targets[0].endpoint_id, p.targets[1].endpoint_id), (a.id, b.id), "池序保持");
        fs::remove_file(&path).ok();
    }

    #[test]
    fn endpoint_update补丁全域_越界悬空各拒_清除生效() {
        let path = selftest_path("patch");
        fs::remove_file(&path).ok();
        let mut st = OpenaiStore::load_from(path.clone());
        let e = st.endpoint_add("http://a/", "kkkkkkkkkk").expect("add");
        // 合法补丁：limit=0、hops=16、自指容灾、单层升档组。
        let v = st
            .endpoint_update(
                e.id,
                &EndpointPatch {
                    active_limit: Some(0),
                    failover_hops: Some(16),
                    failover: Some(Some(target(e.id, "fb"))),
                    upscale: Some(vec![vec![target(e.id, "pro")]]),
                },
            )
            .expect("合法补丁");
        assert_eq!((v.active_limit, v.failover_hops), (0, 16));
        assert_eq!(v.failover, Some(target(e.id, "fb")), "补丁回显含指针自带 model");
        // 越界 hops → Err 含「非法」（400 分流）、表不动。
        match st.endpoint_update(e.id, &EndpointPatch { failover_hops: Some(17), ..Default::default() }) {
            Err(err) => assert!(err.contains("非法"), "hops=17 须拒含「非法」: {err}"),
            Ok(_) => panic!("hops=17 须拒"),
        }
        // 悬空升档成员 → Err 含「不存在」（404 分流）。
        match st.endpoint_update(
            e.id,
            &EndpointPatch { upscale: Some(vec![vec![target(404, "m")]]), ..Default::default() },
        ) {
            Err(err) => assert!(err.contains("端点 404 不存在"), "悬空升档拒 404: {err}"),
            Ok(_) => panic!("悬空升档成员须拒"),
        }
        // 悬空 failover 重指 → 404 分流。
        match st.endpoint_update(e.id, &EndpointPatch { failover: Some(Some(target(404, "m"))), ..Default::default() }) {
            Err(err) => assert!(err.contains("不存在"), "悬空容灾拒: {err}"),
            Ok(_) => panic!("悬空容灾指针须拒"),
        }
        // null 语义：upscale 清空、failover 清除。
        let v = st
            .endpoint_update(
                e.id,
                &EndpointPatch { upscale: Some(vec![]), failover: Some(None), ..Default::default() },
            )
            .expect("清除补丁");
        assert!(v.upscale.is_empty(), "upscale Some(vec![]) = 清空");
        assert_eq!(v.failover, None, "failover Some(None) = 清除");
        // 补丁后落盘重载一致。
        let st2 = OpenaiStore::load_from(path.clone());
        assert_eq!(st2.view().endpoints[0], v);
        // 不存在端点 → Err「端点不存在」。
        match st.endpoint_update(404, &EndpointPatch { active_limit: Some(1), ..Default::default() }) {
            Err(err) => assert!(err.contains("不存在"), "补丁不存在端点: {err}"),
            Ok(_) => panic!("须拒"),
        }
        fs::remove_file(&path).ok();
    }

    #[test]
    fn mask双长度_8字符全遮_20字符前6后4() {
        assert_eq!(mask_apikey("12345678"), "***", "长度 8 → 全遮");
        assert_eq!(mask_apikey("short"), "***", "短于 8 同样全遮");
        let k20 = "sk-abcdefghij123456789"; // 22 字符
        assert_eq!(mask_apikey(k20), "sk-abc…6789");
        let k_exact: String = "0123456789abcdefghij".to_string(); // 恰 20
        assert_eq!(mask_apikey(&k_exact), "012345…ghij");
    }

    #[test]
    fn 空表save字节形与无tmp残留() {
        let path = selftest_path("empty_shape");
        fs::remove_file(&path).ok();
        let st = OpenaiStore::new_with_path(path.clone());
        st.save();
        let written = fs::read_to_string(&path).unwrap();
        println!("[QA] 空表字节形原文: {written}");
        assert_eq!(
            written,
            r#"{"version":2,"endpoints":[],"routes":{}}"#,
            "空表也写 v2 字节形"
        );
        assert!(!PathBuf::from(format!("{}.tmp", path.display())).exists(), "tmp 已 rename");
        fs::remove_file(&path).ok();
    }

    #[test]
    fn next_id不落盘按max加1推导() {
        // 载 {1,2,5}：会话 next_id=6；删 5 → 落盘 {1,2} → 重载推导 max+1=3。
        let path = selftest_path("derive");
        let raw = format!(
            r#"{{"version":2,"endpoints":[{},{},{}],"routes":{{}}}}"#,
            ep(1, "http://a/"),
            ep(2, "http://b/"),
            ep(5, "http://c/")
        );
        fs::write(&path, raw).expect("craft ids {1,2,5}");
        let mut st = OpenaiStore::load_from(path.clone());
        assert!(!st.route_remove("nope"));
        st.endpoint_remove(5).expect("删 5");
        let e = st.endpoint_add("http://d/", "kk").expect("会话内 add");
        assert_eq!(e.id, 6, "会话内 next_id 单调不回收（v1 纪律沿袭）");
        st.endpoint_remove(6).expect("清场");
        drop(st);
        let mut st = OpenaiStore::load_from(path.clone());
        assert!(!fs::read_to_string(&path).unwrap().contains("next_id"), "next_id 不落盘");
        let e2 = st.endpoint_add("http://e/", "kk").expect("add");
        assert_eq!(e2.id, 3, "载 {{1,2}} 重载 → max(id)+1 = 3（如实断）");
        fs::remove_file(&path).ok();
    }

    #[test]
    fn 重复JSON键lastwins与v2字段缺省默认() {
        let path = selftest_path("lastwins");
        let raw = r#"{"version":2,"endpoints":[{"id":1,"url":"http://a/","apikey":"kkkkkkkkkk"}],"routes":{"dup":{"targets":[{"endpoint":1,"model":"first"}]},"dup":{"targets":[{"endpoint":1,"model":"last"}]}}}"#;
        fs::write(&path, raw).expect("写重复键 craft（endpoints 条目缺 v2 新字段亦须可载）");
        let st = OpenaiStore::load_from(path.clone());
        let v = st.view();
        assert_eq!(v.routes["dup"].targets[0].model, "last", "重复 JSON 键 last-wins");
        let e = &v.endpoints[0];
        assert_eq!((e.active_limit, e.failover_hops, e.failover.clone(), e.upscale.len()), (3, 4, None, 0), "v2 字段 serde 默认");
        fs::remove_file(&path).ok();
    }

    #[test]
    fn view与snapshot_全键不入视图_解析池含全凭证() {
        let path = selftest_path("view_snap");
        fs::remove_file(&path).ok();
        let mut st = OpenaiStore::load_from(path.clone());
        let e = st
            .endpoint_add("https://api.x/v1", &sample_key_20())
            .expect("add");
        st.endpoint_update(
            e.id,
            &EndpointPatch {
                active_limit: Some(7),
                failover: Some(Some(target(e.id, "fb"))),
                upscale: Some(vec![vec![target(e.id, "pro")]]),
                ..Default::default()
            },
        )
        .expect("patch");
        st.route_add("route-gpt", vec![target(e.id, "real-model")]).expect("route");
        let json = serde_json::to_string(&st.view()).expect("view 可序列化");
        assert!(!json.contains(&sample_key_20()), "全 key 永不入视图: {json}");
        assert!(json.contains("sk-abc…7890"), "视图含脱敏形");
        assert!(json.contains(r#""active_limit":7"#), "视图含 v2 字段: {json}");
        assert!(json.contains(r#""failover_hops":4"#));
        assert!(json.contains(r#""failover":{"endpoint":1,"model":"fb"}"#), "容灾指针 v2 形: {json}");
        assert!(json.contains(r#""targets":[{"endpoint":1,"model":"real-model"}]"#), "routes v2 值形: {json}");
        let snap = st.snapshot();
        let p = &snap.routes["route-gpt"];
        let t = &p.targets[0];
        assert_eq!((t.endpoint_id, t.url.as_str(), t.model.as_str()), (e.id, "https://api.x/v1", "real-model"));
        assert_eq!(t.apikey, sample_key_20(), "克隆体含全凭证（锁外中继用）");
        fs::remove_file(&path).ok();
    }

    #[test]
    fn endpoint_add_full全字段与默认与越界悬空各拒一式() {
        let path = selftest_path("add_full");
        fs::remove_file(&path).ok();
        let mut st = OpenaiStore::load_from(path.clone());
        let base = st.endpoint_add("http://base/", "kkkkkkkkkk").expect("base");
        // 全字段合法：limit/hops/容灾指针/两组升档。
        let e = st
            .endpoint_add_full(
                "http://hi/",
                "kkkkkkkkkk",
                Some(0),
                Some(16),
                Some(target(base.id, "fb")),
                Some(vec![vec![target(base.id, "pro")], vec![]]),
            )
            .expect("全字段 add");
        assert_eq!((e.id, e.active_limit, e.failover_hops), (2, 0, 16));
        assert_eq!(e.failover, Some(target(base.id, "fb")));
        assert_eq!(e.upscale.len(), 2);
        // None 字段落默认（与 endpoint_add 同形）。
        let d = st.endpoint_add_full("http://d/", "kkkkkkkkkk", None, None, None, None).expect("默认形");
        assert_eq!((d.active_limit, d.failover_hops, d.failover.clone(), d.upscale.len()), (3, 4, None, 0));
        // 越界 hops → 「非法」（400 分流）；悬空引用 → 「不存在」（404 分流）；均不动表。
        assert!(st.endpoint_add_full("http://x/", "kk", None, Some(0), None, None)
            .unwrap_err()
            .contains("非法"));
        assert!(st.endpoint_add_full("http://x/", "kk", None, None, Some(target(404, "m")), None)
            .unwrap_err()
            .contains("端点 404 不存在"));
        assert!(st.endpoint_add_full("http://x/", "kk", None, None, None, Some(vec![vec![target(404, "m")]]))
            .unwrap_err()
            .contains("不存在"));
        assert_eq!(st.view().endpoints.len(), 3, "三拒不动表");
        fs::remove_file(&path).ok();
    }

    #[test]
    fn route_update改名与整池替换与错误分流() {
        let path = selftest_path("route_update");
        fs::remove_file(&path).ok();
        let mut st = OpenaiStore::load_from(path.clone());
        let a = st.endpoint_add("http://a/", "kkkkkkkkkk").expect("a");
        let b = st.endpoint_add("http://b/", "kkkkkkkkkk").expect("b");
        st.route_add("old", vec![target(a.id, "m-a")]).expect("r");
        // 改名：旧键消失、新键在、池保持。
        st.route_update("old", Some("new"), None).expect("改名");
        let v = st.view();
        assert!(!v.routes.contains_key("old") && v.routes.contains_key("new"), "改名生效");
        assert_eq!(v.routes["new"].targets, vec![target(a.id, "m-a")], "改名不动池");
        // 整池替换：成员与序全换。
        st.route_update("new", None, Some(vec![target(b.id, "m-b"), target(a.id, "m-a2")]))
            .expect("换池");
        assert_eq!(st.view().routes["new"].targets.len(), 2);
        assert_eq!(st.view().routes["new"].targets[0].model, "m-b");
        // 空补丁 = 成功不改。
        st.route_update("new", None, None).expect("空补丁");
        // 错误分流：不存在 404 / 重名 400 / 空池 400 / 悬空 404 / 空模型 400。
        assert!(st.route_update("nope", Some("x"), None).unwrap_err().contains("不存在"));
        st.route_add("taken", vec![target(a.id, "m")]).expect("r2");
        assert!(st.route_update("new", Some("taken"), None).unwrap_err().contains("已存在"));
        assert!(st.route_update("new", None, Some(vec![])).unwrap_err().contains("非法"));
        assert!(st.route_update("new", None, Some(vec![target(404, "m")])).unwrap_err().contains("不存在"));
        assert!(st.route_update("new", None, Some(vec![target(a.id, " ")])).unwrap_err().contains("模型"));
        assert_eq!(st.view().routes.len(), 2, "错误分支不动表");
        // 改名+换池一体 + 重载落盘验证。
        st.route_update("new", Some("fin"), Some(vec![target(b.id, "m-z")])).expect("双操作");
        let st2 = OpenaiStore::load_from(path.clone());
        assert_eq!(st2.view().routes["fin"].targets, vec![target(b.id, "m-z")]);
        fs::remove_file(&path).ok();
    }

    #[test]
    fn route_update带padding改名撞现存键拒已存在_不静默覆写() {
        // T3 护栏：查重与 insert 同形（都按 trim 后键）——" b " 撞既存路由 "b" 必拒
        // 「已存在」；此前按裸名查重会跳过闸、insert 静默替换对方池。
        let path = selftest_path("route_update_pad");
        fs::remove_file(&path).ok();
        let mut st = OpenaiStore::load_from(path.clone());
        let a = st.endpoint_add("http://a/", "kkkkkkkkkk").expect("a");
        let b = st.endpoint_add("http://b/", "kkkkkkkkkk").expect("b");
        st.route_add("src", vec![target(a.id, "m-a")]).expect("r");
        st.route_add("b", vec![target(b.id, "m-b")]).expect("r2");
        assert!(st.route_update("src", Some(" b "), None).unwrap_err().contains("已存在"));
        let v = st.view();
        assert!(v.routes.contains_key("src") && v.routes.contains_key("b"), "撞名拒后不动表");
        assert_eq!(v.routes["b"].targets, vec![target(b.id, "m-b")], "b 池未被覆写");
        // 对照：不撞名的带 padding 改名照常放行，落 trim 后键（既有语义不动）。
        st.route_update("src", Some(" pad "), None).expect("不撞 padding 名放行");
        assert!(!st.view().routes.contains_key("src") && st.view().routes.contains_key("pad"));
        fs::remove_file(&path).ok();
    }

    #[test]
    fn qa_manual_v2样例装载与v1保真_真实输出打印() {
        // Manual-QA（数据面即一等真面）：v2 样例档 → load → view JSON dump 打印；
        // 再喂 v1 旧档断言空表 + 字节恒等（前后摘要打印）。输出进 t1-store.txt。
        let path = selftest_path("qa_v2_dump");
        let v2 = r#"{"version":2,"endpoints":[{"id":1,"url":"http://a/","apikey":"kkkkkkkkkk","active_limit":0,"failover_hops":8,"failover":null,"upscale":[[{"endpoint":2,"model":"pro"}]]},{"id":2,"url":"https://b/","apikey":"sk-abcdefghij1234567890","failover":{"endpoint":1,"model":"fb-legacy"}}],"routes":{"gpt":{"targets":[{"endpoint":1,"model":"m-a"},{"endpoint":2,"model":"m-b"}]}}}"#;
        fs::write(&path, v2).expect("写入 v2 样例");
        let st = OpenaiStore::load_from(path.clone());
        let dump = serde_json::to_string_pretty(&st.view()).expect("view 序列化");
        println!("=== Manual-QA A：v2 样例档 load 后 view dump（脱敏形） ===\n{dump}");
        assert_eq!(st.view().endpoints.len(), 2, "v2 样例两条端点在表");
        assert_eq!(st.view().routes["gpt"].targets.len(), 2, "v2 样例路由两成员在池");
        assert!(dump.contains("sk-abc…7890") && !dump.contains("sk-abcdefghij1234567890"), "视图脱敏");

        let v1 = r#"{"next_id":9,"endpoints":[{"id":1,"url":"http://a/","apikey":"kk","modelnames":["legacy"]}],"routes":{"a":{"endpoint":1,"model":"m"}}}"#;
        fs::write(&path, v1).expect("写入 v1 旧档");
        let before = digest(v1.as_bytes());
        let st = OpenaiStore::load_from(path.clone());
        let after_bytes = fs::read(&path).expect("v1 文件仍在");
        let after = digest(&after_bytes);
        println!(
            "=== Manual-QA B：v1 旧档喂入 → 空表={} 前摘要={before:#018x} 后摘要={after:#018x} 字节恒等={} ===",
            st.view().endpoints.is_empty() && st.view().routes.is_empty(),
            after_bytes.as_slice() == v1.as_bytes(),
        );
        assert!(st.view().endpoints.is_empty() && st.view().routes.is_empty(), "v1 旧档空表");
        assert_eq!(before, after, "v1 前后摘要恒等");
        assert_eq!(after_bytes.as_slice(), v1.as_bytes(), "v1 字节恒等");
        fs::remove_file(&path).ok();
    }
}

pub mod metrics;
pub mod pool;
pub mod usage;
pub mod relay;
