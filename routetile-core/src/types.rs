use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};

/// 连接信息（从 BPF 程序或应用传来）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionInfo {
    /// 目标地址（域名或 IP）
    pub destination: String,
    /// 原始目标 IP（当 `destination` 为嗅探/缓存得到的域名时保留，用于 IpCidr 匹配）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<IpAddr>,
    /// 目标端口
    pub port: u16,
    /// 源进程 PID
    pub pid: u32,
    /// 源进程名（/proc/<pid>/comm）
    #[serde(default)]
    pub process: Option<String>,
    /// 源程序的可执行文件全路径（/proc/<pid>/exe）
    #[serde(default)]
    pub exe: Option<String>,
    /// 父进程/祖先进程链（如终端 konsole -> zsh -> git -> git-remote-https），
    /// 让「程序」规则既能按具体命令匹配，也能按终端/父命令一并管住子命令。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ancestors: Vec<String>,
    /// 协议类型
    pub protocol: Protocol,
}

/// 协议类型
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Protocol {
    Tcp,
    Udp,
}

/// 代理动作
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProxyAction {
    /// 直连
    Direct,
    /// 通过代理
    Proxy(ProxyTarget),
    /// 拒绝连接
    Reject,
}

impl ProxyAction {
    /// 供日志与连接记录展示的人类可读动作描述。
    pub fn describe(&self) -> String {
        match self {
            ProxyAction::Direct => "直连".to_string(),
            ProxyAction::Reject => "拒绝".to_string(),
            ProxyAction::Proxy(target) => format!("代理 {:?}", target.proxy_type),
        }
    }
}

/// 代理目标配置
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyTarget {
    /// 代理服务器地址
    pub addr: SocketAddr,
    /// 代理类型
    pub proxy_type: ProxyType,
    /// 认证信息（可选）
    pub auth: Option<ProxyAuth>,
}

/// 代理类型
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProxyType {
    Socks5,
    Http,
}

/// 代理认证
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyAuth {
    pub username: String,
    pub password: String,
}

/// 匹配模式
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum MatchPattern {
    /// 精确域名
    Domain(String),
    /// 域名后缀（*.example.com）
    DomainSuffix(String),
    /// 域名关键词
    DomainKeyword(String),
    /// IP-CIDR
    IpCidr(ipnet::IpNet),
    /// 端口
    Port(u16),
    /// 端口范围
    PortRange(u16, u16),
    /// 进程名或程序路径（大小写不敏感，支持 * 和 ? 通配）
    ///
    /// 对应 Proxifier 规则里的「应用程序」那一列：`chrome`、`*chrome*`、
    /// `/usr/bin/curl` 都算。
    Process(String),
    /// 目标主机通配（`192.168.*`、`*.example.com`、`google.*`）
    HostGlob(String),
}

/// 连接当前处于哪个阶段；只反映传输连接，不判断网页或应用请求是否成功。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionStatus {
    /// 旧版守护进程没有提供状态。
    #[default]
    Unknown,
    Connecting,
    Connected,
    Closed,
    Failed,
    Rejected,
}

/// 一条连接记录（给图形界面展示，并随连接进展更新）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionRecord {
    /// 连接本身的信息
    pub info: ConnectionInfo,
    /// 命中的规则名（没有命中就是 None，走默认动作）
    pub rule_name: Option<String>,
    /// 实际执行的动作，人类可读
    pub action: String,
    /// 处理这条连接的时刻（本地时间 `HH:MM:SS`）。
    /// 老版本守护进程不填这个字段，所以给了默认值，界面显示 `--:--:--`。
    #[serde(default)]
    pub time: String,
    /// 当前连接状态；旧版记录缺少这个字段时不推测成功或失败。
    #[serde(default)]
    pub status: ConnectionStatus,
    /// 建连或传输失败的具体原因。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// 守护进程与图形界面之间的本地 IPC 协议消息。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcMessage {
    /// 查询守护进程状态
    StatusRequest,
    /// 状态响应
    StatusResponse {
        running: bool,
        /// 内核钩子观测到的连接数
        observed: u64,
        processed: u64,
        proxied: u64,
        direct: u64,
        rejected: u64,
        /// 正在接管的 cgroup 路径（界面要显示、要往里加进程）
        cgroup: String,
    },
    /// 查询最近的连接记录
    ConnectionsRequest,
    /// 清空最近的连接记录
    ClearConnections,
    /// 最近连接记录的响应
    ConnectionsResponse { conns: Vec<ConnectionRecord> },
    /// 重新加载配置
    ReloadConfig,
    /// 请求守护进程退出（图形界面的「停止服务」）
    Shutdown,
    /// 响应（通用）
    Response { success: bool, message: String },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn old_record() -> serde_json::Value {
        serde_json::json!({
            "info": {
                "destination": "example.test",
                "port": 443,
                "pid": 7,
                "protocol": "Tcp"
            },
            "rule_name": null,
            "action": "代理 Socks5"
        })
    }

    #[test]
    fn 旧连接记录不会被当成成功() {
        let record: ConnectionRecord = serde_json::from_value(old_record()).unwrap();
        assert_eq!(record.status, ConnectionStatus::Unknown);
        assert_eq!(record.error, None);
        assert!(record.time.is_empty());
    }

    #[test]
    fn 失败状态和原因能完整传给界面() {
        let mut record: ConnectionRecord = serde_json::from_value(old_record()).unwrap();
        record.time = "12:34:56".into();
        record.status = ConnectionStatus::Failed;
        record.error = Some("SOCKS5 认证被拒绝".into());

        let message = serde_json::to_value(&record).unwrap();
        assert_eq!(message["status"], "failed");
        let restored: ConnectionRecord = serde_json::from_value(message).unwrap();
        assert_eq!(restored.status, ConnectionStatus::Failed);
        assert_eq!(restored.error.as_deref(), Some("SOCKS5 认证被拒绝"));
        assert_eq!(restored.time, "12:34:56");
    }
}
