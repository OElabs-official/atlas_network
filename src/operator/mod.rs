//! 操作者（operator）域：设备的主动探测与发现机制。
//!
//! 与被动应答的 [`crate::api`] 相对，本模块下的代码主动在网络上收发探测包。

pub mod discovery;
