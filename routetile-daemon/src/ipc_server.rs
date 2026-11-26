use anyhow::Result;
use routetile_core::ConnectionInfo;
use serde::{Deserialize, Serialize};
use std::path::Path;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tracing::{debug, info};

/// IPC 消息类型
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcMessage {
    /// 查询守护进程状态
    StatusRequest,
    /// 状态响应
    StatusResponse { running: bool, connections: usize },
    /// 连接事件通知
    ConnectionEvent { conn: ConnectionInfo },
    /// 重新加载配置
    ReloadConfig,
    /// 响应（通用）
    Response { success: bool, message: String },
}

pub struct IpcServer {
    listener: UnixListener,
}

impl IpcServer {
    pub fn new(socket_path: &str) -> Result<Self> {
        let path = Path::new(socket_path);
        if path.exists() {
            std::fs::remove_file(path)?;
        }

        let listener = UnixListener::bind(socket_path)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o666))?;
        }

        info!("IPC 服务器监听: {}", socket_path);

        Ok(Self { listener })
    }

    pub async fn run(self) -> Result<()> {
        loop {
            let (stream, _addr) = self.listener.accept().await?;

            tokio::spawn(async move {
                if let Err(e) = Self::handle_client(stream).await {
                    tracing::error!("处理客户端请求失败: {:?}", e);
                }
            });
        }
    }

    async fn handle_client(stream: UnixStream) -> Result<()> {
        let (reader, mut writer) = stream.into_split();
        let mut reader = BufReader::new(reader);
        let mut line = String::new();

        loop {
            line.clear();
            let n = reader.read_line(&mut line).await?;
            if n == 0 {
                break;
            }

            debug!("收到 IPC 消息: {}", line.trim());

            let message: IpcMessage = serde_json::from_str(line.trim())?;
            let response = Self::process_message(message).await;

            let response_json = serde_json::to_string(&response)? + "\n";
            writer.write_all(response_json.as_bytes()).await?;
        }

        Ok(())
    }

    async fn process_message(msg: IpcMessage) -> IpcMessage {
        match msg {
            IpcMessage::StatusRequest => {
                // TODO: 从实际状态获取
                IpcMessage::StatusResponse {
                    running: true,
                    connections: 0,
                }
            }
            IpcMessage::ReloadConfig => {
                // TODO: 实现配置热重载
                IpcMessage::Response {
                    success: true,
                    message: "配置重载功能待实现".to_string(),
                }
            }
            _ => IpcMessage::Response {
                success: false,
                message: "未知消息类型".to_string(),
            },
        }
    }
}
