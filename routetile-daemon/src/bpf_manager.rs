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
use tokio::task;
use tracing::{debug, error, info, warn};

pub struct BpfManager {
    bpf: Bpf,
}

impl BpfManager {
    /// 创建并加载 BPF 程序
    pub fn new(cgroup_path: &Path, config: Config) -> Result<Self> {
        // 加载 BPF 字节码
        let mut bpf = Bpf::load(include_bytes_aligned!(
            "../../target/bpf/routetile-bpf"
        ))
        .context("加载 BPF 程序失败")?;

        // 打开 cgroup 目录获取文件描述符
        use std::os::unix::io::AsRawFd;
        let cgroup_file = std::fs::File::open(cgroup_path)
            .context("打开 cgroup 目录失败")?;
        let cgroup_fd = cgroup_file.as_raw_fd();

        // 附加到 cgroup
        let program: &mut CgroupSockAddr = bpf
            .program_mut("handle_connect4")
            .context("找不到 BPF 程序 handle_connect4")?
            .try_into()
            .context("程序类型转换失败")?;

        program.load().context("加载 BPF 程序失败")?;
        program
            .attach(cgroup_fd)
            .context("附加 BPF 程序到 cgroup 失败")?;

        info!("BPF 程序已附加到: {:?}", cgroup_path);

        Ok(Self { bpf })
    }

    /// 运行事件循环，处理从 BPF 程序接收的连接事件
    pub async fn run_event_loop(mut self, config: Config) -> Result<()> {
        let rule_engine = RuleEngine::new(config);

        // 获取 perf event array
        let mut perf_array = AsyncPerfEventArray::try_from(
            self.bpf.take_map("EVENTS").context("找不到 EVENTS map")?,
        )?;

        // 为每个 CPU 创建一个处理任务
        let cpus = online_cpus().context("获取在线 CPU 失败")?;
        let mut tasks = Vec::new();

        for cpu_id in cpus {
            let mut buf = perf_array.open(cpu_id, None)?;
            let engine = rule_engine.clone();

            let task = task::spawn(async move {
                let mut buffers = vec![BytesMut::with_capacity(1024); 10];

                loop {
                    let events = buf.read_events(&mut buffers).await;
                    match events {
                        Ok(read) => {
                            for buf in buffers.iter_mut().take(read.read) {
                                let event = parse_event(buf);
                                if let Some(conn) = event {
                                    Self::handle_connection(&engine, &conn).await;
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

    async fn handle_connection(engine: &RuleEngine, conn: &ConnectionInfo) {
        debug!("新连接: {}:{} (pid={})", conn.destination, conn.port, conn.pid);

        let rule_match = engine.match_connection(conn);

        info!(
            "连接 {}:{} 匹配规则: {:?} -> {:?}",
            conn.destination, conn.port, rule_match.rule_name, rule_match.action
        );

        // TODO: 根据 action 执行代理转发或拒绝
        match rule_match.action {
            routetile_core::ProxyAction::Direct => {
                debug!("直连");
            }
            routetile_core::ProxyAction::Proxy(target) => {
                debug!("通过代理: {:?}", target);
                // TODO: 实现代理转发
            }
            routetile_core::ProxyAction::Reject => {
                warn!("拒绝连接");
                // TODO: 实现连接拒绝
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
