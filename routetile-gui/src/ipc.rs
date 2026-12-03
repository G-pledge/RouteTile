use anyhow::Result;
use routetile_core::{ConnectionInfo, ConnectionRecord};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

/// 守护进程状态快照。
#[derive(Debug, Clone, Default)]
pub struct Status {
    pub running: bool,
    /// 内核钩子观测到的连接数
    #[allow(dead_code)]
    pub observed: u64,
    pub processed: u64,
    pub proxied: u64,
    pub direct: u64,
    pub rejected: u64,
    /// 守护进程正在接管的 cgroup 路径
    pub cgroup: String,
}

/// IPC 消息类型（必须与 routetile-daemon 的 ipc_server 保持一致）
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcMessage {
    /// 查询守护进程状态
    StatusRequest,
    /// 状态响应
    StatusResponse {
        running: bool,
        observed: u64,
        processed: u64,
        proxied: u64,
        direct: u64,
        rejected: u64,
        cgroup: String,
    },
    /// 查询最近连接记录
    ConnectionsRequest,
    /// 清空最近连接记录
    ClearConnections,
    /// 最近连接记录的响应
    ConnectionsResponse { conns: Vec<ConnectionRecord> },
    /// 连接事件通知
    ConnectionEvent { conn: ConnectionInfo },
    /// 重新加载配置
    ReloadConfig,
    /// 请求守护进程退出
    Shutdown,
    /// 响应（通用）
    Response { success: bool, message: String },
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

        let response: IpcMessage = serde_json::from_str(&response_line)?;
        Ok(response)
    }

    /// 查询守护进程状态
    pub async fn get_status(&self) -> Result<Status> {
        let response = self.send_message(&IpcMessage::StatusRequest).await?;

        match response {
            IpcMessage::StatusResponse {
                running,
                observed,
                processed,
                proxied,
                direct,
                rejected,
                cgroup,
            } => Ok(Status {
                running,
                observed,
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
        let response = self.send_message(&IpcMessage::Shutdown).await?;

        match response {
            IpcMessage::Response { success, message } => {
                if success {
                    Ok(message)
                } else {
                    anyhow::bail!("{}", message)
                }
            }
            _ => anyhow::bail!("意外的响应类型"),
        }
    }

    /// 查询最近的连接记录
    pub async fn get_connections(&self) -> Result<Vec<ConnectionRecord>> {
        let response = self.send_message(&IpcMessage::ConnectionsRequest).await?;

        match response {
            IpcMessage::ConnectionsResponse { conns } => Ok(conns),
            IpcMessage::Response { message, .. } => anyhow::bail!("{}", message),
            _ => anyhow::bail!("意外的响应类型"),
        }
    }

    /// 清空守护进程缓存的最近连接记录
    pub async fn clear_connections(&self) -> Result<String> {
        let response = self.send_message(&IpcMessage::ClearConnections).await?;

        match response {
            IpcMessage::Response { success, message } => {
                if success {
                    Ok(message)
                } else {
                    anyhow::bail!("{}", message)
                }
            }
            _ => anyhow::bail!("意外的响应类型"),
        }
    }

    /// 重新加载配置，成功时返回守护进程的说明文字
    pub async fn reload_config(&self) -> Result<String> {
        let response = self.send_message(&IpcMessage::ReloadConfig).await?;

        match response {
            IpcMessage::Response { success, message } => {
                if success {
                    Ok(message)
                } else {
                    anyhow::bail!("{}", message)
                }
            }
            _ => anyhow::bail!("意外的响应类型"),
        }
    }
}