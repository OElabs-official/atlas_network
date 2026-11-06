//! openai.json 配置域：FileDoc 同构存储 + endpoint/route CRUD + apikey 脱敏视图。
//!
//! 钉死接口与语义见 `.omo/plans/openai-proxy.md`（todo 1）。要点（语义即法律）：
//! - [`OpenaiStore::load_from`]：文件缺失/损坏 → `log::warn!` + 空表，**绝不改写或清空原文件**；
//!   routes 中引用不存在 endpoint 的条目逐条 skip + warn（镜像 `port_forwards` 逐项容忍）。
//! - `save`：写 `{path}.tmp` 后 `rename`，原子落盘（强制）；空表也写
//!   `{"next_id":1,"endpoints":[],"routes":{}}`。routes 为 BTreeMap（声明性偏离：
//!   保存键字典序规范化；重复 JSON 键 serde last-wins）。
//! - `next_id = max(文件 next_id, 最大 endpoint id + 1, 1)`，单调不回收。
//! - apikey 脱敏（[`mask_apikey`]）贯穿 view/回显；全 key 永不入 log。
//! - 本模块无锁：外层 RwLock（快照-克隆-放锁）属 T4 装配；无 HTTP/metrics 代码。

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::prelude;

/// 一条上游端点规则（openai.json `endpoints` 元素）。`modelnames` 缺省为空数组。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EndpointRule {
    pub id: u32,
    pub url: String,
    pub apikey: String,
    #[serde(default)]
    pub modelnames: Vec<String>,
}

/// 路由映射目标（openai.json `routes` 值形）：路由名 → 端点 id + 上游真实模型名。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RouteTarget {
    pub endpoint: u32,
    pub model: String,
}

/// openai.json 文件形态：
/// `{"next_id":N,"endpoints":[{"id":N,"url":u,"apikey":k,"modelnames":[..]}],"routes":{名:{endpoint,model}}}`。
#[derive(Serialize, Deserialize)]
struct FileDoc {
    next_id: u32,
    endpoints: Vec<EndpointRule>,
    routes: BTreeMap<String, RouteTarget>,
}

/// 端点脱敏视图（view/回显一律以此出行，全 key 不出存储）。
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct EndpointView {
    pub id: u32,
    pub url: String,
    /// 已按 [`mask_apikey`] 打码。
    pub apikey: String,
    pub modelnames: Vec<String>,
}

/// 配置视图（GET /openai 数据形；apikey 恒脱敏）。
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct StoreView {
    pub endpoints: Vec<EndpointView>,
    pub routes: BTreeMap<String, RouteTarget>,
}

/// 解析后的路由：路由名拼接端点全凭证（中继锁外使用的克隆体成员）。
#[derive(Clone, Debug)]
pub struct ResolvedRoute {
    pub endpoint_id: u32,
    pub url: String,
    /// 全 key（仅内存克隆体；view/log 面走 [`mask_apikey`]）。
    pub apikey: String,
    /// 发往上游的真实模型名。
    pub model: String,
}

/// 存储时点快照（克隆体，供中继在锁外路由请求；routes 值含解析后 target）。
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub endpoints: Vec<EndpointRule>,
    pub routes: BTreeMap<String, ResolvedRoute>,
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

/// openai 配置注册表：端点 + 路由 + openai.json 持久化（无锁，外层 RwLock 属 T4）。
pub struct OpenaiStore {
    path: PathBuf,
    next_id: u32,
    endpoints: Vec<EndpointRule>,
    routes: BTreeMap<String, RouteTarget>,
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

    /// 从指定路径读 openai.json。缺失/损坏 → warn + 空表，绝不改写原文件；
    /// `next_id = max(文件 next_id, 最大 endpoint id + 1, 1)`；
    /// apikey 含头值非法字符的端点逐条 skip + warn（[`apikey_illegal]，F2 V-1）；
    /// routes 中引用不存在端点（含被跳端点）的条目逐条 skip + warn（其余条目保留）。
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
        let mut max_id: u32 = 0;
        for e in &doc.endpoints {
            if e.id > max_id {
                max_id = e.id;
            }
        }
        st.next_id = doc.next_id.max(max_id.saturating_add(1)).max(1);
        // 手编文件纵深（F2 V-1 第二入口）：apikey 违头值字符集的端点逐条 warn+skip，
        // 其余照常装载、文件永不因校验改写/删除（T1 保真决议）。next_id 已按全量
        // 文件端点计过 max，坏条目 id 同样不回收。指向被跳端点的路由由下方既有
        // 路由引用体检按孤悬清除——**此顺序（先筛端点、后检路由）必须保持**。
        for e in doc.endpoints {
            if apikey_illegal(&e.apikey) {
                log::warn!(
                    "openai 配置端点 {} apikey 含非法控制字符（HTTP 头值不允许），已跳过该条",
                    e.id
                );
                continue;
            }
            st.endpoints.push(e);
        }
        for (name, target) in doc.routes {
            if st.endpoints.iter().any(|e| e.id == target.endpoint) {
                st.routes.insert(name, target);
            } else {
                log::warn!(
                    "openai 配置路由 {name} 引用不存在端点 {}，已跳过该条",
                    target.endpoint
                );
            }
        }
        st
    }

    /// 默认位置加载：`load_from(project_dir()/openai.json)`。
    pub fn load_default() -> Self {
        Self::load_from(prelude::project_dir().join("openai.json"))
    }

    /// 新增端点：url 必须 http(s)://、apikey 非空；next_id 分配 u32 并落盘。
    /// 返回脱敏视图（全 key 不回传、不入 log）。
    pub fn endpoint_add(
        &mut self,
        url: &str,
        apikey: &str,
        modelnames: Vec<String>,
    ) -> Result<EndpointView, String> {
        check_url(url)?;
        if apikey.trim().is_empty() {
            return Err("端点 apikey 不能为空".to_string());
        }
        // 文案含「非法」不含「不存在」→ 控制面 oai_err 恒落 400（F2 V-1 拒存）。
        if apikey_illegal(apikey) {
            return Err("端点 apikey 含非法控制字符（HTTP 头值不允许）".to_string());
        }
        let id = self.next_id;
        self.next_id = id.saturating_add(1);
        let rule = EndpointRule {
            id,
            url: url.to_string(),
            apikey: apikey.to_string(),
            modelnames,
        };
        let view = EndpointView {
            id: rule.id,
            url: rule.url.clone(),
            apikey: mask_apikey(&rule.apikey),
            modelnames: rule.modelnames.clone(),
        };
        self.endpoints.push(rule);
        self.save();
        Ok(view)
    }

    /// 删除端点：被 routes 引用 → Err 中文（含全部引用路由名），不级联删路由；
    /// 不存在 → Err；成功 → 被删端点的脱敏视图 + 落盘。
    pub fn endpoint_remove(&mut self, id: u32) -> Result<EndpointView, String> {
        let refs: Vec<&str> = self
            .routes
            .iter()
            .filter(|(_, t)| t.endpoint == id)
            .map(|(n, _)| n.as_str())
            .collect();
        if !refs.is_empty() {
            return Err(format!(
                "端点 {id} 正被路由引用，无法删除：{}",
                refs.join("、")
            ));
        }
        let Some(idx) = self.endpoints.iter().position(|e| e.id == id) else {
            return Err("端点不存在".to_string());
        };
        let rule = self.endpoints.remove(idx);
        self.save();
        Ok(EndpointView {
            id: rule.id,
            url: rule.url,
            apikey: mask_apikey(&rule.apikey),
            modelnames: rule.modelnames,
        })
    }

    /// 新增路由：重名 / 未知端点 / model 空 → Err 中文；成功登记并落盘。
    pub fn route_add(&mut self, name: &str, endpoint: u32, model: &str) -> Result<RouteTarget, String> {
        if self.routes.contains_key(name) {
            return Err(format!("路由 {name} 已存在"));
        }
        if !self.endpoints.iter().any(|e| e.id == endpoint) {
            return Err(format!("端点 {endpoint} 不存在"));
        }
        if model.trim().is_empty() {
            return Err("模型名不能为空".to_string());
        }
        let target = RouteTarget {
            endpoint,
            model: model.to_string(),
        };
        self.routes.insert(name.to_string(), target.clone());
        self.save();
        Ok(target)
    }

    /// 删除路由：不存在 → false；移除 → true + 落盘。
    pub fn route_remove(&mut self, name: &str) -> bool {
        if self.routes.remove(name).is_none() {
            return false;
        }
        self.save();
        true
    }

    /// 脱敏配置视图：apikey 恒经 [`mask_apikey`]，全 key 不入视图。
    pub fn view(&self) -> StoreView {
        StoreView {
            endpoints: self
                .endpoints
                .iter()
                .map(|e| EndpointView {
                    id: e.id,
                    url: e.url.clone(),
                    apikey: mask_apikey(&e.apikey),
                    modelnames: e.modelnames.clone(),
                })
                .collect(),
            routes: self.routes.clone(),
        }
    }

    /// 克隆体快照：routes 值解析为 [`ResolvedRoute`]（端点 url/apikey 全凭证 +
    /// 上游真实模型），供中继锁外使用。存储内部引用保证可解析，`filter_map`
    /// 仅作纵深防御。
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            endpoints: self.endpoints.clone(),
            routes: self
                .routes
                .iter()
                .filter_map(|(name, t)| {
                    self.endpoints
                        .iter()
                        .find(|e| e.id == t.endpoint)
                        .map(|e| (name.clone(), ResolvedRoute {
                            endpoint_id: e.id,
                            url: e.url.clone(),
                            apikey: e.apikey.clone(),
                            model: t.model.clone(),
                        }))
                })
                .collect(),
        }
    }

    /// 原子落盘：serde（紧凑形，routes 键字典序）→ `{path}.tmp` → `rename`。
    /// 失败仅告警（内存登记不回滚）。
    fn save(&self) {
        let doc = FileDoc {
            next_id: self.next_id,
            endpoints: self.endpoints.clone(),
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
    fn 损坏形态_截断与错类型与缺next_id均保真() {
        let path = selftest_path("corrupt");
        for raw in [
            r#"{"next_id":2,"endpoints":[{"id":1,"url""#, // 截断
            r#"{"next_id":"two","endpoints":[],"routes":{}}"#, // 错类型
            r#"{"endpoints":[],"routes":{}}"#,             // 缺 next_id 整档拒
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
    fn 损坏后CRUD仍可写新档() {
        let path = selftest_path("corrupt_then_add");
        fs::write(&path, b"{}}").expect("写入损坏档");
        let mut st = OpenaiStore::load_from(path.clone());
        let e = st
            .endpoint_add("https://api.example.com/v1", "k-12345678901234", vec![])
            .expect("损坏后 add 仍可用");
        assert_eq!(e.id, 1, "空表 next_id 从 1 起");
        let st2 = OpenaiStore::load_from(path.clone());
        assert_eq!(st2.view().endpoints.len(), 1, "新档合法可重载");
        fs::remove_file(&path).ok();
    }

    #[test]
    fn routes引用缺失端点逐项skip_其余保留() {
        let path = selftest_path("orphan");
        let raw = r#"{"next_id":4,"endpoints":[{"id":1,"url":"http://a/","apikey":"kkkkkkkkkk"}],"routes":{"good":{"endpoint":1,"model":"m"},"bad1":{"endpoint":9,"model":"m"},"bad2":{"endpoint":8,"model":"m"}}}"#;
        fs::write(&path, raw).expect("写入手 craft");
        let st = OpenaiStore::load_from(path.clone());
        let v = st.view();
        assert_eq!(v.routes.len(), 1, "孤儿路由逐条 skip，合法条目保留");
        assert!(v.routes.contains_key("good"));
        assert_eq!(fs::read_to_string(&path).unwrap(), raw, "skip 不改写原文件");
        fs::remove_file(&path).ok();
    }

    #[test]
    fn endpoint_add校验三式() {
        let path = selftest_path("add_check");
        fs::remove_file(&path).ok();
        let mut st = OpenaiStore::load_from(path.clone());
        match st.endpoint_add("ftp://x/", "key", vec![]) {
            Err(e) => assert!(e.contains("http://"), "非 http(s) 前缀拒: {e}"),
            Ok(_) => panic!("非 http(s) 前缀须拒"),
        }
        match st.endpoint_add("https://x/", "   ", vec![]) {
            Err(e) => assert!(e.contains("apikey"), "空 apikey 拒: {e}"),
            Ok(_) => panic!("空 apikey 须拒"),
        }
        let ok = st
            .endpoint_add("http://x/", &sample_key_20(), vec!["m".into()])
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
            match st.endpoint_add("http://x/", bad, vec![]) {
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
        st.endpoint_add("http://x/", "sk-a\tb", vec![])
            .expect("TAB 为合法头值字节，放行");
        st.endpoint_add("http://x/", "sk-中文密钥-key", vec![])
            .expect("≥0x80 UTF-8 放行");
        fs::remove_file(&path).ok();
    }

    #[test]
    fn endpoint_add拒尾行粘贴形key_尾换行即毒() {
        // F2 V-1 用例②：操作员粘贴含尾行键 "sk-x\n"（非空、trim 只用于判空）同样拒。
        let path = selftest_path("add_trailing_nl");
        fs::remove_file(&path).ok();
        let mut st = OpenaiStore::load_from(path.clone());
        match st.endpoint_add("http://x/", "sk-x\n", vec![]) {
            Err(e) => assert!(e.contains("apikey") && e.contains("非法"), "{e}"),
            Ok(v) => panic!("尾行粘贴形须拒: {v:?}"),
        }
        st.endpoint_add("http://x/", "sk-x", vec![])
            .expect("同键去尾换行即合法");
        fs::remove_file(&path).ok();
    }

    #[test]
    fn load_from坏apikey端点skip_孤悬路由随体检清除_文件保真() {
        // F2 V-1 用例③（第二入口：手编 openai.json）：坏端点 warn+skip、好端点照常
        // 装载；指向被跳端点的路由由既有路由引用体检按孤悬清除（先筛端点、后检路由
        // 的顺序即本用例所证）；文件永不因校验改写。
        let path = selftest_path("load_bad_key");
        let raw = r#"{"next_id":3,"endpoints":[{"id":1,"url":"http://a/","apikey":"kkkkkkkkkk"},{"id":2,"url":"http://b/","apikey":"sk\u0001bad"}],"routes":{"good":{"endpoint":1,"model":"m"},"orphan":{"endpoint":2,"model":"m"}}}"#;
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
        let e = st
            .endpoint_add("http://c/", "kk", vec![])
            .expect("skip 后 CRUD 正常");
        assert_eq!(e.id, 3, "next_id 按全量文件端点计 max，坏条目 id 不回收");
        fs::remove_file(&path).ok();
    }

    #[test]
    fn endpoint_remove被引用拒除含路由名_清引用后可删() {
        let path = selftest_path("rm_ref");
        fs::remove_file(&path).ok();
        let mut st = OpenaiStore::load_from(path.clone());
        let e = st
            .endpoint_add("https://api.x/v1", &sample_key_20(), vec![])
            .expect("add");
        st.route_add("gpt-pro", e.id, "real-a").expect("r1");
        st.route_add("embed", e.id, "real-b").expect("r2");
        match st.endpoint_remove(e.id) {
            Err(err) => {
                assert!(err.contains("gpt-pro") && err.contains("embed"), "拒除错误须列引用路由名: {err}");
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
    fn route_add重名与未知端点与空模型各拒一式() {
        let path = selftest_path("route_check");
        fs::remove_file(&path).ok();
        let mut st = OpenaiStore::load_from(path.clone());
        let e = st
            .endpoint_add("https://api.x/v1", "kkkkkkkkkk", vec![])
            .expect("add");
        st.route_add("dup", e.id, "m").expect("首条");
        match st.route_add("dup", e.id, "m2") {
            Err(err) => assert!(err.contains("dup"), "重名错误含路由名: {err}"),
            Ok(_) => panic!("重名须拒"),
        }
        match st.route_add("new", e.id + 41, "m") {
            Err(err) => assert!(err.contains("端点"), "未知端点拒: {err}"),
            Ok(_) => panic!("未知端点须拒"),
        }
        match st.route_add("new", e.id, "  ") {
            Err(err) => assert!(err.contains("模型"), "空模型拒: {err}"),
            Ok(_) => panic!("空模型须拒"),
        }
        assert_eq!(st.view().routes.len(), 1, "三拒之后仅首条在表");
        assert!(!st.route_remove("no-such"), "route_remove 不存在 → false");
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
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            r#"{"next_id":1,"endpoints":[],"routes":{}}"#,
            "空表也写字节形"
        );
        assert!(!PathBuf::from(format!("{}.tmp", path.display())).exists(), "tmp 已 rename");
        fs::remove_file(&path).ok();
    }

    #[test]
    fn next_id跨重启单调() {
        let path = selftest_path("monotonic");
        fs::write(
            &path,
            r#"{"next_id":6,"endpoints":[{"id":3,"url":"http://a/","apikey":"kk"},{"id":6,"url":"http://a2/","apikey":"kk"}],"routes":{"r":{"endpoint":6,"model":"m"}}}"#,
        )
        .expect("craft 载 6 存档（id 6 已消费）");
        let mut st = OpenaiStore::load_from(path.clone());
        let e = st
            .endpoint_add("http://b/", "kk", vec![])
            .expect("add");
        assert_eq!(e.id, 7, "载 6 存档（next_id=6、最大 id=6）再载 → 下一个 7");
        drop(st);
        fs::write(
            &path,
            r#"{"next_id":1,"endpoints":[{"id":5,"url":"http://a/","apikey":"kk"}],"routes":{}}"#,
        )
        .expect("craft next_id 滞后档");
        let st2 = OpenaiStore::load_from(path.clone());
        let v = st2.view();
        assert_eq!(v.endpoints.len(), 1);
        let mut st2 = st2;
        let e2 = st2.endpoint_add("http://c/", "kk", vec![]).expect("add");
        assert_eq!(e2.id, 6, "next_id = max(文件, 最大 id+1)");
        fs::remove_file(&path).ok();
    }

    #[test]
    fn 重复JSON键lastwins与modelnames缺省() {
        let path = selftest_path("lastwins");
        let raw = r#"{"next_id":2,"endpoints":[{"id":1,"url":"http://a/","apikey":"kk"}],"routes":{"dup":{"endpoint":1,"model":"first"},"dup":{"endpoint":1,"model":"last"}}}"#;
        fs::write(&path, raw).expect("写重复键 craft（endpoints 条目缺 modelnames 亦须可载）");
        let st = OpenaiStore::load_from(path.clone());
        let v = st.view();
        assert_eq!(v.routes["dup"].model, "last", "重复 JSON 键 last-wins");
        assert!(v.endpoints[0].modelnames.is_empty(), "modelnames serde default");
        fs::remove_file(&path).ok();
    }

    #[test]
    fn view与snapshot_全键不入视图_克隆体含解析target() {
        let path = selftest_path("view_snap");
        fs::remove_file(&path).ok();
        let mut st = OpenaiStore::load_from(path.clone());
        let e = st
            .endpoint_add("https://api.x/v1", &sample_key_20(), vec!["a".into(), "b".into()])
            .expect("add");
        st.route_add("route-gpt", e.id, "real-model").expect("route");
        let json = serde_json::to_string(&st.view()).expect("view 可序列化");
        assert!(!json.contains(&sample_key_20()), "全 key 永不入视图: {json}");
        assert!(json.contains("sk-abc…7890"), "视图含脱敏形");
        assert!(json.contains(r#""modelnames":["a","b"]"#));
        let snap = st.snapshot();
        let r = &snap.routes["route-gpt"];
        assert_eq!((r.endpoint_id, r.url.as_str(), r.model.as_str()), (e.id, "https://api.x/v1", "real-model"));
        assert_eq!(r.apikey, sample_key_20(), "克隆体含全凭证（锁外中继用）");
        fs::remove_file(&path).ok();
    }
}

pub mod metrics;
pub mod usage;
pub mod relay;
