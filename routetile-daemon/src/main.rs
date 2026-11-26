mod bpf_manager;
mod ipc_server;
mod proxy_handler;
mod stats;

use anyhow::{Context, Result};
use clap::Parser;
use routetile_core::{Config, RuleEngine};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use tracing::{error, info};

#[derive(Parser)]
#[command(name = "routetile-daemon")]
#[command(about = "RouteTile 守护进程（需要 root 权限）")]
struct Args {
    /// 配置文件路径
    #[arg(short, long, default_value = "/etc/routetile/config.toml")]
    config: PathBuf,

    /// cgroup 路径（要代理的进程组）
    #[arg(short = 'g', long, default_value = "/sys/fs/cgroup")]
    cgroup: PathBuf,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();

    // 检查 root 权限
    if !nix::unistd::Uid::effective().is_root() {
        anyhow::bail!("routetile-daemon 需要 root 权限才能加载 BPF 程序");
    }

    // 加载配置
    let config = Config::from_file(&args.config)
        .with_context(|| format!("加载配置文件失败: {:?}", args.config))?;

    // 初始化日志
    init_logging(&config.log_level)?;

    info!("RouteTile daemon 启动中...");
    info!("配置文件: {:?}", args.config);
    info!("cgroup 路径: {:?}", args.cgroup);
    info!("IPC socket: {}", config.socket_path);

    // 加载并附加 BPF 程序
    let bpf = bpf_manager::BpfManager::new(&args.cgroup, config.clone())
        .context("初始化 BPF 管理器失败")?;
    info!("BPF 程序已加载并附加到 cgroup");

    // 规则引擎与统计：BPF 事件循环和 IPC 服务器共享同一份
    let socket_path = config.socket_path.clone();
    let engine = Arc::new(RwLock::new(RuleEngine::new(config)));
    let stats = stats::Stats::shared();

    // 启动 IPC 服务器
    let ipc_server = ipc_server::IpcServer::new(
        &socket_path,
        Arc::clone(&engine),
        Arc::clone(&stats),
        &args.config,
    )
    .context("创建 IPC 服务器失败")?;

    // 启动事件处理循环
    tokio::select! {
        result = bpf.run_event_loop(Arc::clone(&engine), Arc::clone(&stats)) => {
            error!("BPF 事件循环退出: {:?}", result);
        }
        result = ipc_server.run() => {
            error!("IPC 服务器退出: {:?}", result);
        }
        _ = tokio::signal::ctrl_c() => {
            info!("收到 Ctrl-C，正在关闭...");
        }
    }

    Ok(())
}

fn init_logging(level: &str) -> Result<()> {
    tracing_subscriber::fmt()
        .with_max_level(match level {
            "trace" => tracing::Level::TRACE,
            "debug" => tracing::Level::DEBUG,
            "warn" => tracing::Level::WARN,
            "error" => tracing::Level::ERROR,
            _ => tracing::Level::INFO,
        })
        .with_target(false)
        .init();

    Ok(())
}
