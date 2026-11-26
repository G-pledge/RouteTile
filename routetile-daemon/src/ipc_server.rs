use anyhow::Result;
use std::path::Path;
use tokio::net::UnixListener;
use tracing::info;

pub struct IpcServer {
    listener: UnixListener,
}

impl IpcServer {
    pub fn new(socket_path: &str) -> Result<Self> {
        // 如果 socket 文件已存在，删除它
        let path = Path::new(socket_path);
        if path.exists() {
            std::fs::remove_file(path)?;
        }

        let listener = UnixListener::bind(socket_path)?;
        
        // 设置权限，让普通用户也能连接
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
            
            // 为每个连接创建任务
            tokio::spawn(async move {
                if let Err(e) = Self::handle_client(stream).await {
                    tracing::error!("处理客户端请求失败: {:?}", e);
                }
            });
        }
    }

    async fn handle_client(_stream: tokio::net::UnixStream) -> Result<()> {
        // TODO: 实现 IPC 协议
        // - 接收 CLI/GUI 的命令（查询状态、修改配置、热重载等）
        // - 推送连接统计、日志等信息
        Ok(())
    }
}
