use anyhow::Result;
use routetile_core::ConnectionInfo;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

/// IPC 消息类型
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcMessage {
    /// 查询守护进程状态
    StatusRequest,
    /// 状态响应
    StatusResponse {
        running: bool,
        connections: usize,
        processed: usize,
    },
    /// 连接事件通知
    ConnectionEvent { conn: ConnectionInfo },
    /// 重新加载配置
    ReloadConfig,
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

        // 发送消息
        let json = serde_json::to_string(message)?;
        writer.write_all(json.as_bytes()).await?;
        writer.write_all(b"\n").await?;

        // 接收响应
        let mut response_line = String::new();
        reader.read_line(&mut response_line).await?;

        let response: IpcMessage = serde_json::from_str(&response_line)?;
        Ok(response)
    }

    /// 查询 daemon 状态
    pub async fn get_status(&self) -> Result<(bool, usize, usize)> {
        let response = self.send_message(&IpcMessage::StatusRequest).await?;

        match response {
            IpcMessage::StatusResponse {
                running,
                connections,
                processed,
            } => Ok((running, connections, processed)),
            _ => anyhow::bail!("意外的响应类型"),
        }
    }

    /// 重新加载配置
    pub async fn reload_config(&self) -> Result<bool> {
        let response = self.send_message(&IpcMessage::ReloadConfig).await?;

        match response {
            IpcMessage::Response { success, .. } => Ok(success),
            _ => anyhow::bail!("意外的响应类型"),
        }
    }
}
