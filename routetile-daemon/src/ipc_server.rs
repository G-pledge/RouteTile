use crate::stats::{Recent, SharedStats};
use anyhow::Result;
use routetile_core::{Config, ConnectionInfo, ConnectionRecord, RuleEngine};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use tokio::sync::Notify;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tracing::{debug, info, warn};

/// IPC 消息类型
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
    /// 连接事件通知
    ConnectionEvent { conn: ConnectionInfo },
    /// 重新加载配置
    ReloadConfig,
    /// 请求守护进程退出（图形界面的「停止服务」）
    Shutdown,
    /// 响应（通用）
    Response { success: bool, message: String },
}

pub struct IpcServer {
    listener: UnixListener,
    /// 收到 Shutdown 时唤醒主循环
    shutdown: Arc<Notify>,
    engine: Arc<RwLock<RuleEngine>>,
    stats: SharedStats,
    recent: Arc<Recent>,
    config_path: PathBuf,
    cgroup: PathBuf,
}

impl IpcServer {
    pub fn new(
        socket_path: &str,
        engine: Arc<RwLock<RuleEngine>>,
        stats: SharedStats,
        recent: Arc<Recent>,
        config_path: impl Into<PathBuf>,
        shutdown: Arc<Notify>,
        cgroup: impl Into<PathBuf>,
    ) -> Result<Self> {
        let path = Path::new(socket_path);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if path.exists() {
            std::fs::remove_file(path)?;
        }

        let listener = UnixListener::bind(socket_path)?;

        // 图形界面以普通用户身份运行，必须能连上这个 socket
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o666))?;
        }

        info!("IPC 服务器监听: {}", socket_path);

        Ok(Self {
            listener,
            shutdown,
            engine,
            stats,
            recent,
            config_path: config_path.into(),
            cgroup: cgroup.into(),
        })
    }

    pub async fn run(self) -> Result<()> {
        let server = Arc::new(self);

        loop {
            let (stream, _addr) = server.listener.accept().await?;
            let server = Arc::clone(&server);

            tokio::spawn(async move {
                if let Err(e) = server.handle_client(stream).await {
                    tracing::error!("处理客户端请求失败: {:?}", e);
                }
            });
        }
    }

    async fn handle_client(&self, stream: UnixStream) -> Result<()> {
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

            let message: IpcMessage = match serde_json::from_str(line.trim()) {
                Ok(message) => message,
                Err(e) => {
                    warn!("无法解析 IPC 消息: {:?}", e);
                    let reply = IpcMessage::Response {
                        success: false,
                        message: format!("消息格式错误: {}", e),
                    };
                    writer.write_all((serde_json::to_string(&reply)? + "\n").as_bytes()).await?;
                    continue;
                }
            };

            let wants_shutdown = matches!(message, IpcMessage::Shutdown);

            let response = self.process_message(message);
            let response_json = serde_json::to_string(&response)? + "\n";
            writer.write_all(response_json.as_bytes()).await?;

            if wants_shutdown {
                // 先把「正在退出」回给界面，再叫醒主循环
                info!("收到界面停止请求，通知主循环退出");
                self.shutdown.notify_waiters();
                break;
            }
        }

        Ok(())
    }

    fn process_message(&self, msg: IpcMessage) -> IpcMessage {
        match msg {
            IpcMessage::StatusRequest => {
                let snapshot = self.stats.snapshot();
                IpcMessage::StatusResponse {
                    running: true,
                    observed: self.stats.observed(),
                    processed: snapshot.processed,
                    proxied: snapshot.proxied,
                    direct: snapshot.direct,
                    rejected: snapshot.rejected,
                    cgroup: self.cgroup.display().to_string(),
                }
            }
            IpcMessage::ConnectionsRequest => IpcMessage::ConnectionsResponse {
                conns: self.recent.snapshot(),
            },
            IpcMessage::ClearConnections => {
                self.recent.clear();
                IpcMessage::Response {
                    success: true,
                    message: "已清空连接记录".to_string(),
                }
            }
            IpcMessage::Shutdown => IpcMessage::Response {
                success: true,
                message: "守护进程正在退出，防火墙规则会一并清理".to_string(),
            },
            IpcMessage::ReloadConfig => match self.reload() {
                Ok(counts) => IpcMessage::Response {
                    success: true,
                    message: format!(
                        "已重新加载 {} 个代理 / {} 条规则",
                        counts.0, counts.1
                    ),
                },
                Err(e) => IpcMessage::Response {
                    success: false,
                    message: format!("重新加载失败: {}", e),
                },
            },
            _ => IpcMessage::Response {
                success: false,
                message: "未知消息类型".to_string(),
            },
        }
    }

    /// 重新读取配置文件并替换规则引擎。
    fn reload(&self) -> Result<(usize, usize)> {
        let config = Config::from_file(&self.config_path)?;
        let counts = (config.proxies.len(), config.rules.len());

        let mut engine = self
            .engine
            .write()
            .map_err(|_| anyhow::anyhow!("规则引擎锁已损坏"))?;
        *engine = RuleEngine::new(config);

        info!("配置已重新加载: {} 个代理 / {} 条规则", counts.0, counts.1);
        Ok(counts)
    }
}