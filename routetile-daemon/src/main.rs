mod bpf_manager;
mod dns_cache;
mod firewall;
mod ipc_server;
mod proc_lookup;
mod proxy_handler;
mod relay;
mod sniff;
mod stats;
mod udp_relay;

use anyhow::{Context, Result};
use clap::Parser;
use routetile_core::config::InterceptScope;
use routetile_core::{Config, RuleEngine};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use tracing::{debug, error, info, warn};

#[derive(Parser)]
#[command(name = "routetile-daemon")]
#[command(about = "RouteTile 守护进程（需要 root 权限）")]
struct Args {
    /// 配置文件路径
    #[arg(short, long, default_value = "/etc/routetile/config.toml")]
    config: PathBuf,

    /// cgroup 路径（intercept = Cgroup 时要接管的进程组；默认 All 时不作限制）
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
    if unsafe { libc::geteuid() != 0 } {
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
        "接管范围: {}",
        match config.intercept {
            InterceptScope::All => "全部程序（root 进程除外），由规则决定谁走代理",
            InterceptScope::Cgroup => "只接管路由组里的程序",
        }
    );

    // 把子组交给「真正的那个人」，这样之后把程序放进来就不用再提权
    match give_cgroup_to_caller(&args.cgroup) {
        Ok(Some(owner)) => {
            if config.intercept == InterceptScope::Cgroup {
                info!("路由组已交给 {}，普通权限也能往里面加进程", owner);
            } else {
                debug!("路由组已交给 {}", owner);
            }
        }
        Ok(None) => debug!("没找到发起者用户，路由组保持 root 所有"),
        Err(e) => warn!("调整路由组所有者失败: {:#}", e),
    }

    // 加载并附加 BPF 程序。
    // 观测钩子挂在「会被接管的那批进程」的 cgroup 上：管全部进程时就挂根组，
    // 否则挂路由组。这个钩子只上报、只返回 1（放行），不改变任何行为。
    let observe_at: std::path::PathBuf = match config.intercept {
        InterceptScope::All => std::path::PathBuf::from("/sys/fs/cgroup"),
        InterceptScope::Cgroup => args.cgroup.clone(),
    };
    let bpf = bpf_manager::BpfManager::new(&observe_at)
        .context("初始化 BPF 管理器失败")?;
    info!("BPF 程序已加载并附加到 cgroup");

    // 规则引擎、统计、最近连接、DNS 缓存：TCP/UDP 中继、BPF 事件循环、IPC 服务器共享同一份
    let socket_path = config.socket_path.clone();
    let engine = Arc::new(RwLock::new(RuleEngine::new(config.clone())));
    let stats = stats::Stats::shared();
    let recent = stats::Recent::shared();
    let dns_cache = dns_cache::DnsCache::shared();

    // 上游代理地址要放行，否则代理自身的流量会被规则再拐回中继
    let bypass: Vec<std::net::SocketAddr> = config
        .proxies
        .iter()
        .map(|proxy| proxy.addr)
        .collect();

    // 安装接管规则（TCP redirect + UDP TPROXY + 策略路由；活着期间有效，退出时自动清掉）
    let redirect_guard = if args.no_redirect {
        info!("--no-redirect：跳过 nftables 与策略路由规则，只有观测和 IPC 生效");
        None
    } else {
        Some(
            firewall::RedirectGuard::install(
                &args.cgroup,
                args.relay_port,
                &bypass,
                config.intercept,
            )
            .context("安装接管规则失败（需要 root、nftables 和 iproute2）")?,
        )
    };

    // TCP + UDP 中继共用运行上下文
    let relay_env = relay::RelayEnv {
        engine: Arc::clone(&engine),
        stats: Arc::clone(&stats),
        recent: Arc::clone(&recent),
        dns_cache,
        port: args.relay_port,
        cgroup: args.cgroup.clone(),
        intercept: config.intercept,
    };
    let relay = relay::Relay::new(
        relay_env.clone(),
        std::time::Duration::from_millis(args.sniff_ms),
    );
    let udp_relay = udp_relay::UdpRelay::new(relay_env);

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
        &args.cgroup,
    )
    .context("创建 IPC 服务器失败")?;

    info!(
        "就绪：TCP+UDP 中继端口 {}，嗅探超时 {}ms，接管规则 {}",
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
            error!("TCP 中继退出: {:?}", result);
        }
        result = udp_relay.run() => {
            error!("UDP 中继退出: {:?}", result);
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

/// 把路由组（含里面的控制文件）交给发起这次启动的用户。
///
/// 经 pkexec 启动时身份在 `PKEXEC_UID`，经 sudo 启动时在 `SUDO_UID`。
/// 交接之后，普通用户自己就能把进程写进 cgroup.procs，不必再 sudo。
fn give_cgroup_to_caller(cgroup: &Path) -> Result<Option<String>> {
    let raw = std::env::var("PKEXEC_UID")
        .or_else(|_| std::env::var("SUDO_UID"))
        .ok();

    let Some(uid) = raw.and_then(|s| s.parse::<u32>().ok()) else {
        return Ok(None);
    };

    let (gid, username) = lookup_user(uid)?;

    // 目录和里面的控制文件都要交，否则普通用户还是写不进去
    std::os::unix::fs::chown(cgroup, Some(uid), Some(gid))
        .with_context(|| format!("chown {} 失败", cgroup.display()))?;

    if let Ok(entries) = std::fs::read_dir(cgroup) {
        for entry in entries.flatten() {
            let path = entry.path();
            if let Err(e) = std::os::unix::fs::chown(&path, Some(uid), Some(gid)) {
                debug!("chown {} 失败: {}", path.display(), e);
            }
        }
    }

    Ok(Some(username))
}

fn lookup_user(uid: u32) -> Result<(u32, String)> {
    let pwd = unsafe { libc::getpwuid(uid) };
    anyhow::ensure!(!pwd.is_null(), "PKEXEC_UID / SUDO_UID 对应的用户不存在");
    let (gid, name_ptr) = unsafe { ((*pwd).pw_gid, (*pwd).pw_name) };
    let name = if name_ptr.is_null() {
        uid.to_string()
    } else {
        unsafe { std::ffi::CStr::from_ptr(name_ptr) }
            .to_string_lossy()
            .into_owned()
    };
    Ok((gid, name))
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
