use crate::stats::SharedStats;
use anyhow::{Context, Result};
use aya::{
    include_bytes_aligned,
    maps::perf::AsyncPerfEventArray,
    programs::CgroupSockAddr,
    util::online_cpus,
    Bpf,
};
use bytes::BytesMut;
use routetile_core::{Config, ConnectionInfo, Protocol, RuleEngine};
use std::path::Path;
use std::sync::{Arc, RwLock};
use tokio::task;
use tracing::{debug, error, info, warn};

pub struct BpfManager {
    bpf: Bpf,
}

impl BpfManager {
    /// 创建并加载 BPF 程序
    pub fn new(cgroup_path: &Path, _config: Config) -> Result<Self> {
        // 加载 BPF 字节码
        let mut bpf = Bpf::load(include_bytes_aligned!(
            "../../target/bpf/routetile-bpf"
        ))
        .context("加载 BPF 程序失败")?;

        // 打开 cgroup 目录获取文件描述符
        let cgroup_file = std::fs::File::open(cgroup_path)
            .context("打开 cgroup 目录失败")?;

        // 附加到 cgroup
        let program: &mut CgroupSockAddr = bpf
            .program_mut("handle_connect4")
            .context("找不到 BPF 程序 handle_connect4")?
            .try_into()
            .context("程序类型转换失败")?;

        program.load().context("加载 BPF 程序失败")?;
        program
            .attach(&cgroup_file)
            .context("附加 BPF 程序到 cgroup 失败")?;

        info!("BPF 程序已附加到: {:?}", cgroup_path);

        Ok(Self { bpf })
    }

    /// 运行事件循环，处理从 BPF 程序接收的连接事件
    pub async fn run_event_loop(
        mut self,
        engine: Arc<RwLock<RuleEngine>>,
        stats: SharedStats,
    ) -> Result<()> {
        // 获取 perf event array
        let mut perf_array = AsyncPerfEventArray::try_from(
            self.bpf.take_map("EVENTS").context("找不到 EVENTS map")?,
        )?;

        // 为每个 CPU 创建一个处理任务
        let cpus = online_cpus().context("获取在线 CPU 失败")?;
        let mut tasks = Vec::new();

        for cpu_id in cpus {
            let mut buf = perf_array.open(cpu_id, None)?;
            let engine = Arc::clone(&engine);
            let stats = Arc::clone(&stats);

            let task = task::spawn(async move {
                let mut buffers = vec![BytesMut::with_capacity(1024); 10];

                loop {
                    let events = buf.read_events(&mut buffers).await;
                    match events {
                        Ok(read) => {
                            for buf in buffers.iter_mut().take(read.read) {
                                let event = parse_event(buf);
                                if let Some(conn) = event {
                                    Self::handle_connection(&engine, &stats, &conn).await;
                                }
                            }
                        }
                        Err(e) => {
                            error!("读取 perf event 失败: {:?}", e);
                            break;
                        }
                    }
                }
            });

            tasks.push(task);
        }

        // 等待所有任务
        for task in tasks {
            task.await?;
        }

        Ok(())
    }

    async fn handle_connection(
        engine: &Arc<RwLock<RuleEngine>>,
        stats: &SharedStats,
        conn: &ConnectionInfo,
    ) {
        debug!("新连接: {}:{} (pid={})", conn.destination, conn.port, conn.pid);
        stats.record_processed();

        // 取锁只包住匹配这一下，不要在持锁时 await
        let rule_match = match engine.read() {
            Ok(engine) => engine.match_connection(conn),
            Err(_) => {
                error!("规则引擎锁已损坏，无法匹配连接");
                return;
            }
        };

        info!(
            "连接 {}:{} 匹配规则: {:?} -> {:?}",
            conn.destination, conn.port, rule_match.rule_name, rule_match.action
        );

        match rule_match.action {
            routetile_core::ProxyAction::Direct => {
                stats.record_direct();
                debug!("直连");
            }
            routetile_core::ProxyAction::Proxy(target) => {
                stats.record_proxied();
                debug!("通过代理: {:?}", target);
                // TODO: 真正建立到代理的连接并转发流量
            }
            routetile_core::ProxyAction::Reject => {
                stats.record_rejected();
                warn!("拒绝连接");
                // TODO: 让 BPF 侧返回拒绝码
            }
        }
    }
}

// 解析从 BPF 接收的事件
fn parse_event(buf: &BytesMut) -> Option<ConnectionInfo> {
    if buf.len() < 11 {
        // pid(4) + addr(4) + port(2) + protocol(1)
        return None;
    }

    let pid = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let addr = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let port = u16::from_be_bytes([buf[8], buf[9]]);
    let protocol = buf[10];

    // 把 IP 地址转成字符串
    let destination = format!(
        "{}.{}.{}.{}",
        (addr >> 24) & 0xFF,
        (addr >> 16) & 0xFF,
        (addr >> 8) & 0xFF,
        addr & 0xFF
    );

    Some(ConnectionInfo {
        destination,
        port,
        pid,
        protocol: if protocol == 6 {
            Protocol::Tcp
        } else {
            Protocol::Udp
        },
    })
}
