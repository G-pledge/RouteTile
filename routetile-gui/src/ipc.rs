use anyhow::Result;
use routetile_core::{ConnectionRecord, IpcMessage};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

/// 守护进程状态快照。
#[derive(Debug, Clone, Default)]
pub struct Status {
    pub running: bool,
    pub processed: u64,
    pub proxied: u64,
    pub direct: u64,
    pub rejected: u64,
    /// 守护进程正在接管的 cgroup 路径
    pub cgroup: String,
}

#[derive(Clone)]
pub struct IpcClient {
    socket_path: String,
}

impl IpcClient {
    pub fn new(socket_path: String) -> Self {
        Self { socket_path }
    }

    /// 发送消息并接收响应
    pub async fn send_message(&self, message: &IpcMessage) -> Result<IpcMessage> {
        let stream = UnixStream::connect(&self.socket_path).await?;
        let (reader, mut writer) = stream.into_split();
        let mut reader = BufReader::new(reader);

        let json = serde_json::to_string(message)?;
        writer.write_all(json.as_bytes()).await?;
        writer.write_all(b"\n").await?;

        let mut response_line = String::new();
        reader.read_line(&mut response_line).await?;

        Ok(serde_json::from_str(&response_line)?)
    }

    async fn send_expect_ok(&self, message: &IpcMessage) -> Result<String> {
        match self.send_message(message).await? {
            IpcMessage::Response { success: true, message } => Ok(message),
            IpcMessage::Response { message, .. } => anyhow::bail!("{}", message),
            _ => anyhow::bail!("意外的响应类型"),
        }
    }

    /// 查询守护进程状态
    pub async fn get_status(&self) -> Result<Status> {
        match self.send_message(&IpcMessage::StatusRequest).await? {
            IpcMessage::StatusResponse {
                running,
                processed,
                proxied,
                direct,
                rejected,
                cgroup,
                ..
            } => Ok(Status {
                running,
                processed,
                proxied,
                direct,
                rejected,
                cgroup,
            }),
            IpcMessage::Response { message, .. } => anyhow::bail!("{}", message),
            _ => anyhow::bail!("意外的响应类型"),
        }
    }

    /// 请求守护进程退出（会顺带清理防火墙规则）
    pub async fn shutdown(&self) -> Result<String> {
        self.send_expect_ok(&IpcMessage::Shutdown).await
    }

    /// 查询最近的连接记录
    pub async fn get_connections(&self) -> Result<Vec<ConnectionRecord>> {
        match self.send_message(&IpcMessage::ConnectionsRequest).await? {
            IpcMessage::ConnectionsResponse { conns } => Ok(conns),
            IpcMessage::Response { message, .. } => anyhow::bail!("{}", message),
            _ => anyhow::bail!("意外的响应类型"),
        }
    }

    /// 清空守护进程缓存的最近连接记录
    pub async fn clear_connections(&self) -> Result<String> {
        self.send_expect_ok(&IpcMessage::ClearConnections).await
    }

    /// 重新加载配置，成功时返回守护进程的说明文字
    pub async fn reload_config(&self) -> Result<String> {
        self.send_expect_ok(&IpcMessage::ReloadConfig).await
    }
}