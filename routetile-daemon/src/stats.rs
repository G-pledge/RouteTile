//! 运行统计。
//!
//! 守护进程是唯一知道真实连接情况的地方，所以计数都放在这里，
//! 由 IPC 读取后交给图形界面显示。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// 当前本地时间，格式 `HH:MM:SS`。
///
/// 自己拼而不是拉 chrono：只要时分秒，`localtime_r` 已经够了，
/// 而且它认系统时区（chrono 还得额外操心 tz 数据）。
pub fn now_hms() -> String {
    unsafe {
        let mut now: libc::time_t = 0;
        libc::time(&mut now);
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&now, &mut tm).is_null() {
            return "--:--:--".to_string();
        }
        format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec)
    }
}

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
    inner: std::sync::Mutex<std::collections::VecDeque<(u64, routetile_core::ConnectionRecord)>>,
    capacity: usize,
    next_id: AtomicU64,
}

impl Recent {
    pub fn shared() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            inner: std::sync::Mutex::new(std::collections::VecDeque::new()),
            capacity: 200,
            next_id: AtomicU64::new(1),
        })
    }

    /// 返回独立编号，避免同一秒发往相同目标的连接互相改错状态。
    pub fn push(&self, record: routetile_core::ConnectionRecord) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut queue) = self.inner.lock() {
            if queue.len() >= self.capacity {
                queue.pop_front();
            }
            queue.push_back((id, record));
        }
        id
    }

    pub fn update(
        &self,
        id: u64,
        status: routetile_core::ConnectionStatus,
        error: Option<String>,
    ) -> bool {
        if let Ok(mut queue) = self.inner.lock() {
            if let Some((_, record)) = queue.iter_mut().find(|(entry_id, _)| *entry_id == id) {
                record.status = status;
                record.error = error;
                return true;
            }
        }
        // 旧记录可能已经被挤出缓冲区，不能误改后来占据这个位置的记录。
        false
    }

    pub fn snapshot(&self) -> Vec<routetile_core::ConnectionRecord> {
        self.inner
            .lock()
            .map(|queue| queue.iter().map(|(_, record)| record.clone()).collect())
            .unwrap_or_default()
    }

    pub fn clear(&self) {
        if let Ok(mut queue) = self.inner.lock() {
            queue.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connection() -> routetile_core::ConnectionRecord {
        routetile_core::ConnectionRecord {
            info: routetile_core::ConnectionInfo {
                destination: "example.test".into(),
                ip: None,
                port: 443,
                pid: 1,
                process: None,
                exe: None,
                ancestors: Vec::new(),
                protocol: routetile_core::Protocol::Tcp,
            },
            rule_name: None,
            action: "直连".into(),
            time: "12:34:56".into(),
            status: routetile_core::ConnectionStatus::Connecting,
            error: None,
        }
    }

    #[test]
    fn 同时连同一目标也各自更新状态() {
        use routetile_core::ConnectionStatus;

        let recent = Recent::shared();
        let first = recent.push(connection());
        let second = recent.push(connection());
        assert_ne!(first, second);
        assert!(recent.update(second, ConnectionStatus::Failed, Some("连接被拒绝".into())));
        assert!(recent.update(first, ConnectionStatus::Connected, None));

        let records = recent.snapshot();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].status, ConnectionStatus::Connected);
        assert_eq!(records[0].error, None);
        assert_eq!(records[1].status, ConnectionStatus::Failed);
        assert_eq!(records[1].error.as_deref(), Some("连接被拒绝"));
    }

    #[test]
    fn 旧记录被挤出后不会改到新连接() {
        use routetile_core::ConnectionStatus;

        let recent = Recent::shared();
        let old = recent.push(connection());
        for _ in 0..recent.capacity {
            recent.push(connection());
        }
        assert!(!recent.update(old, ConnectionStatus::Failed, Some("旧连接出错".into())));
        let records = recent.snapshot();
        assert_eq!(records.len(), recent.capacity);
        assert!(records.iter().all(|record| record.status == ConnectionStatus::Connecting));
    }

    #[test]
    fn 时间格式是时分秒() {
        let text = now_hms();
        assert_eq!(text.len(), 8, "应该是 HH:MM:SS：{}", text);

        let parts: Vec<&str> = text.split(':').collect();
        assert_eq!(parts.len(), 3, "应该有三段：{}", text);

        let hour: u32 = parts[0].parse().expect("小时要能解析");
        let min: u32 = parts[1].parse().expect("分钟要能解析");
        let sec: u32 = parts[2].parse().expect("秒要能解析");
        assert!(hour < 24 && min < 60 && sec < 60, "取值范围不对：{}", text);
    }
}
