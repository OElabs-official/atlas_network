//! cfg(test) 夹具：per-test tag 的临时 net.json 之上的 Net 装配（两注册表与装配链测试共用）。
//!
//! 夹具一律落 `prelude::project_dir()` 下 `net_harness_*` 前缀（与既有 selftest_* 同根
//! 不互踩；**绝不占用根 net.json 与旧格式 port.json/proxy.json 根文件名**——
//! 真实根文件零触碰，`真实路径_两规则往返产物` 带前后快照钉死）。

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use super::{Kind, Net, Store};
use crate::http_proxy::{Proxies, ProxyEvent, Spawner};
use crate::port_forwards::Forwards;
use crate::prelude;

/// 具名夹具路径（`net_harness_<name>`）。
pub(crate) fn fixture(name: &str) -> PathBuf {
    prelude::project_dir().join(format!("net_harness_{name}"))
}

/// 每测试独立 net.json 夹具（tag 唯一）。
pub(crate) fn net_path(tag: &str) -> PathBuf {
    fixture(&format!("{tag}.json"))
}

/// 清理夹具（含 tmp 残影）。
pub(crate) fn cleanup(path: &Path) {
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(format!("{}.tmp", path.display()));
}

/// throwaway bind :0 探测空闲端口（并发测试防互踩）。
pub(crate) async fn free_port() -> u16 {
    let l = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.expect("probe bind :0");
    let p = l.local_addr().expect("probe addr").port();
    drop(l);
    p
}

/// 记录型 spawner 缝（M1 事件形单测探针）。
pub(crate) fn recorder() -> (Arc<Mutex<Vec<ProxyEvent>>>, Spawner) {
    let sink = Arc::new(Mutex::new(Vec::new()));
    let slot = Arc::clone(&sink);
    (
        sink,
        Box::new(move |ev| {
            slot.lock().expect("事件锁").push(ev.clone());
            Ok(())
        }),
    )
}

/// 空载 Net：store 由 `path` fail-soft 装载（缺席=空表），两注册表空。
pub(crate) fn empty_net(path: &Path) -> Net {
    net_with_px(path, Proxies::new())
}

/// 空载 Net（自定义 px——spawner 缝注入位）。
pub(crate) fn net_with_px(path: &Path, px: Proxies) -> Net {
    Net {
        store: Store::load(path),
        fw: Forwards::new(),
        px,
        net_path: path.to_path_buf(),
    }
}

/// 全装配链（与 main.rs 网络段同形）：Store::load → 两表切片登记 → fw 绑定重放
/// → px 挂接（无操作缝）；返回 Net 与装配期错误合集（load/replay/attach 依序合并）。
pub(crate) async fn assemble(path: &Path) -> (Net, Vec<String>) {
    let store = Store::load(path);
    let (mut fw, mut errors) = Forwards::load_from_slice(&store.split(Kind::Forward));
    let (mut px, px_load) = Proxies::load_from_slice(&store.split(Kind::Proxy));
    errors.extend(px_load);
    errors.extend(fw.replay_binds().await);
    errors.extend(px.attach());
    let net = Net { store, fw, px, net_path: path.to_path_buf() };
    (net, errors)
}
