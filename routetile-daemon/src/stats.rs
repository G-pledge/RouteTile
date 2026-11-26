//! 运行统计。
//!
//! 守护进程是唯一知道真实连接情况的地方，所以计数都放在这里，
//! 由 IPC 读取后交给图形界面显示。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// 统计计数器（多 CPU 事件循环共享，所以用原子类型）。
#[derive(Debug, Default)]
pub struct Stats {
    /// 内核钩子观测到的连接数（只用于诊断，不对外展示）
    observed: AtomicU64,
    /// 中继实际处理了多少条连接
    processed: AtomicU64,
    /// 命中规则后走了代理
    proxied: AtomicU64,
    /// 直连
    direct: AtomicU64,
    /// 被拒绝
    rejected: AtomicU64,
}

/// 某一时刻的统计快照。
#[derive(Debug, Clone, Copy, Default)]
pub struct Snapshot {
    pub processed: u64,
    pub proxied: u64,
    pub direct: u64,
    pub rejected: u64,
}

pub type SharedStats = Arc<Stats>;

impl Stats {
    pub fn shared() -> SharedStats {
        Arc::new(Self::default())
    }

    pub fn record_observed(&self) {
        self.observed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn observed(&self) -> u64 {
        self.observed.load(Ordering::Relaxed)
    }

    pub fn record_processed(&self) {
        self.processed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_proxied(&self) {
        self.proxied.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_direct(&self) {
        self.direct.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_rejected(&self) {
        self.rejected.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            processed: self.processed.load(Ordering::Relaxed),
            proxied: self.proxied.load(Ordering::Relaxed),
            direct: self.direct.load(Ordering::Relaxed),
            rejected: self.rejected.load(Ordering::Relaxed),
        }
    }
}
/// 最近处理过的连接（环形缓冲，给图形界面看）。
pub struct Recent {
    inner: std::sync::Mutex<std::collections::VecDeque<routetile_core::ConnectionRecord>>,
    capacity: usize,
}

impl Recent {
    pub fn shared() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            inner: std::sync::Mutex::new(std::collections::VecDeque::new()),
            capacity: 200,
        })
    }

    pub fn push(&self, record: routetile_core::ConnectionRecord) {
        if let Ok(mut queue) = self.inner.lock() {
            if queue.len() >= self.capacity {
                queue.pop_front();
            }
            queue.push_back(record);
        }
    }

    pub fn snapshot(&self) -> Vec<routetile_core::ConnectionRecord> {
        self.inner
            .lock()
            .map(|queue| queue.iter().cloned().collect())
            .unwrap_or_default()
    }
}
