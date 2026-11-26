mod bpf_manager;
mod firewall;
mod ipc_server;
mod proxy_handler;
mod relay;
mod sniff;
mod stats;

use anyhow::{Context, Result};
use clap::Parser;
use routetile_core::{Config, RuleEngine};
use std::io::IsTerminal;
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

    /// cgroup 路径（要代理的进程组）。默认只用专用子组，
    /// 避免把整台机器的流量一起接管
    #[arg(short = 'g', long, default_value = "/sys/fs/cgroup/routetile")]
    cgroup: PathBuf,

    /// 本地中继监听端口
    #[arg(long, default_value_t = 12345)]
    relay_port: u16,

    /// 不安装 nftables 重定向规则（只跑观测和 IPC，便于排查问题）
    #[arg(long)]
    no_redirect: bool,

    /// 嗅探域名最多等待的毫秒数
    #[arg(long, default_value_t = 200)]
    sniff_ms: u64,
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

    // 子组不存在就建出来，否则第一次用还要手动 mkdir
    if !args.cgroup.exists() {
        std::fs::create_dir_all(&args.cgroup)
            .with_context(|| format!("创建 cgroup 目录失败: {:?}", args.cgroup))?;
        info!("已创建 cgroup: {:?}", args.cgroup);
    }
    info!(
        "把要代理的程序放进路由组： echo $$ | sudo tee {}/cgroup.procs",
        args.cgroup.display()
    );

    // 加载并附加 BPF 程序
    let bpf = bpf_manager::BpfManager::new(&args.cgroup, config.clone())
        .context("初始化 BPF 管理器失败")?;
    info!("BPF 程序已加载并附加到 cgroup");

    // 规则引擎、统计、最近连接：中继、BPF 事件循环、IPC 服务器共享同一份
    let socket_path = config.socket_path.clone();
    let engine = Arc::new(RwLock::new(RuleEngine::new(config.clone())));
    let stats = stats::Stats::shared();
    let recent = stats::Recent::shared();

    // 上游代理地址要放行，否则代理自身的流量会被规则再拐回中继
    let bypass: Vec<std::net::SocketAddr> = config
        .proxies
        .iter()
        .map(|proxy| proxy.addr)
        .collect();

    // 安装重定向规则（活着期间有效，退出时自动清掉）
    let redirect_guard = if args.no_redirect {
        info!("--no-redirect：跳过 nftables 规则，只有观测和 IPC 生效");
        None
    } else {
        Some(
            firewall::RedirectGuard::install(&args.cgroup, args.relay_port, &bypass)
                .context("安装重定向规则失败（需要 root 和 nftables）")?,
        )
    };

    // 中继：真正搬运字节的地方
    let relay = relay::Relay::new(
        Arc::clone(&engine),
        Arc::clone(&stats),
        Arc::clone(&recent),
        args.relay_port,
        std::time::Duration::from_millis(args.sniff_ms),
    );

    // 界面点「停止服务」时用它叫醒主循环
    let shutdown = Arc::new(tokio::sync::Notify::new());

    // 启动 IPC 服务器
    let ipc_server = ipc_server::IpcServer::new(
        &socket_path,
        Arc::clone(&engine),
        Arc::clone(&stats),
        Arc::clone(&recent),
        &args.config,
        Arc::clone(&shutdown),
    )
    .context("创建 IPC 服务器失败")?;

    info!(
        "就绪：中继端口 {}，嗅探超时 {}ms，重定向规则 {}",
        args.relay_port,
        args.sniff_ms,
        if redirect_guard.is_some() { "已安装" } else { "未安装" }
    );

    tokio::select! {
        result = bpf.run_event_loop(Arc::clone(&stats)) => {
            error!("BPF 事件循环退出: {:?}", result);
        }
        result = ipc_server.run() => {
            error!("IPC 服务器退出: {:?}", result);
        }
        result = relay.run() => {
            error!("中继退出: {:?}", result);
        }
        _ = tokio::signal::ctrl_c() => {
            info!("收到 Ctrl-C，正在关闭...");
        }
        _ = shutdown.notified() => {
            info!("收到界面停止请求，正在清理并退出...");
        }
    }

    // 显式清理，保证异常退出也不留脏规则和假 socket
    drop(redirect_guard);
    let _ = std::fs::remove_file(&socket_path);
    info!("已退出，防火墙规则和 IPC socket 均已清理");

    Ok(())
}

fn init_logging(level: &str) -> Result<()> {
    tracing_subscriber::fmt()
        // 输出到文件时不要塞终端颜色码，否则日志没法读也没法解析
        .with_ansi(std::io::stderr().is_terminal())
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
