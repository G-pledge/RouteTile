//! 本地中继：真正搬运字节的地方。
//!
//! 每来一条被重定向过来的连接：
//! 1. 用 `SO_ORIGINAL_DST` 问内核「这条连接原本要去哪」
//! 2. 需要域名规则时，先嗅一眼 TLS SNI / HTTP Host
//! 3. 查规则引擎拿到动作（直连 / 走代理 / 拒绝）
//! 4. 建上游连接，双向搬运字节

use crate::dns_cache::DnsCache;
use crate::proc_lookup;
use crate::proxy_handler::{self, Target};
use crate::sniff::{self, Sniffed};
use crate::stats::{Recent, SharedStats};
use anyhow::Result;
use routetile_core::types::ConnectionInfo;
use routetile_core::config::InterceptScope;
use routetile_core::{ConnectionRecord, ConnectionStatus, Protocol, ProxyAction, RuleEngine};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, info, warn};

/// 包含连接代理及代理握手，避免无响应的上游一直挂在「连接中」。
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// 中继主体。
pub struct Relay {
    engine: Arc<RwLock<RuleEngine>>,
    stats: SharedStats,
    recent: Arc<Recent>,
    dns_cache: Arc<DnsCache>,
    port: u16,
    /// 嗅探最多等多久
    sniff_budget: Duration,
    /// 路由组路径（要查连接归属哪个程序时用）
    cgroup: PathBuf,
    /// 接管范围：决定查归属进程时扫哪些进程
    intercept: InterceptScope,
}

impl Relay {
    pub fn new(
        engine: Arc<RwLock<RuleEngine>>,
        stats: SharedStats,
        recent: Arc<Recent>,
        dns_cache: Arc<DnsCache>,
        port: u16,
        sniff_budget: Duration,
        cgroup: PathBuf,
        intercept: InterceptScope,
    ) -> Self {
        Self {
            engine,
            stats,
            recent,
            dns_cache,
            port,
            sniff_budget,
            cgroup,
            intercept,
        }
    }

    pub async fn run(self) -> Result<()> {
        let relay = Arc::new(self);

        let v4 = TcpListener::bind((Ipv4Addr::LOCALHOST, relay.port))
            .await
            .map_err(|e| anyhow::anyhow!("中继监听 127.0.0.1:{} 失败: {}", relay.port, e))?;
        info!("中继监听 127.0.0.1:{}", relay.port);

        // IPv6 目标会被重定向到 ::1，能监听就一起监听
        if let Ok(v6) = TcpListener::bind((Ipv6Addr::LOCALHOST, relay.port)).await {
            info!("中继监听 [::1]:{}", relay.port);
            let task_relay = Arc::clone(&relay);
            tokio::spawn(async move { task_relay.accept_loop(v6).await });
        }

        relay.accept_loop(v4).await
    }

    async fn accept_loop(self: Arc<Self>, listener: TcpListener) -> Result<()> {
        loop {
            let (client, peer) = listener.accept().await?;
            let relay = Arc::clone(&self);
            tokio::spawn(async move {
                if let Err(e) = relay.handle(client, peer).await {
                    debug!("处理连接失败（{}）: {:#}", peer, e);
                }
            });
        }
    }

    async fn handle(&self, client: TcpStream, peer: SocketAddr) -> Result<()> {
        let Some(orig) = original_dst(&client) else {
            warn!(
                "拿不到连接的原始目标（{}）。通常是重定向规则没装上，\
                 或者这条连接不是被重定向来的",
                peer
            );
            return Ok(());
        };

        self.handle_orig(client, orig).await
    }

    /// 已知原始目标时的处理流程。
    ///
    /// 拆出来是为了能直接测：测试里不需要真的装 nftables 规则。
    pub async fn handle_orig(&self, client: TcpStream, orig: SocketAddr) -> Result<()> {
        let _ = client.set_nodelay(true);

        // 总是对常见 HTTP/HTTPS 端口嗅探 SNI / Host，并尝试从 DNS 缓存回查域名：
        // 即使配置里没有域名规则（比如只配了按程序分流），把真实域名交给上游代理做远程解析
        // 才能避开本地 DNS 污染和「本机有 IPv6 但代理节点不通 IPv6」导致的建连失败。
        let host = match sniff::sniff_host(&client, orig.port(), self.sniff_budget).await {
            Sniffed::Host(host) => {
                // 反写进共享 DNS 缓存，让同站点后续的 UDP/QUIC 也能带上域名走远程解析
                self.dns_cache.insert(orig.ip(), host.clone(), 300);
                Some(host)
            }
            Sniffed::Unknown => self.dns_cache.lookup(orig.ip()),
        };

        let dest = match &host {
            Some(host) => Target::Name {
                host: host.clone(),
                port: orig.port(),
            },
            None => proxy_handler::ip_target(orig.ip(), orig.port()),
        };

        // 重定向过来的连接仍保留客户端原来的本地地址和端口，
        // 挪到阻塞线程池做 /proc 查表，绝不卡住 Tokio 异步转发线程。
        let local = client.peer_addr().ok();
        let intercept = self.intercept;
        let cgroup = self.cgroup.clone();
        let (pid, process, exe, ancestors) = tokio::task::spawn_blocking(move || {
            let owner = match (intercept, local) {
                (InterceptScope::Cgroup, Some(local)) => {
                    let candidates = proc_lookup::cgroup_pids(&cgroup);
                    proc_lookup::owner_of_connection(local, orig, &candidates)
                }
                (InterceptScope::All, Some(local)) => {
                    proc_lookup::owner_of_connection_anywhere(local, orig)
                }
                _ => None,
            };
            match owner.and_then(proc_lookup::process_info) {
                Some(info) => (owner.unwrap_or(0), Some(info.name), info.exe, info.ancestors),
                None => (0, None, None, Vec::new()),
            }
        })
        .await
        .unwrap_or((0, None, None, Vec::new()));

        if pid == 0 {
            debug!(
                "查不到 {}:{} 的归属进程，界面会显示问号，带「程序」条件的规则也不会命中",
                dest.host(),
                dest.port()
            );
        }

        let conn = ConnectionInfo {
            destination: dest.host(),
            ip: Some(orig.ip()),
            port: orig.port(),
            pid,
            process,
            exe,
            ancestors,
            protocol: Protocol::Tcp,
        };

        let rule_match = match self.engine.read() {
            Ok(engine) => engine.match_connection(&conn),
            Err(_) => {
                warn!("规则引擎锁已损坏，连接按直连处理");
                return Ok(());
            }
        };

        let action_text = describe(&rule_match.action);
        let record_id = self.recent.push(ConnectionRecord {
            info: conn.clone(),
            rule_name: rule_match.rule_name.clone(),
            action: action_text.clone(),
            time: crate::stats::now_hms(),
            status: if matches!(rule_match.action, ProxyAction::Reject) {
                ConnectionStatus::Rejected
            } else {
                ConnectionStatus::Connecting
            },
            error: None,
        });

        let upstream = match &rule_match.action {
            ProxyAction::Direct => {
                self.stats.record_processed();
                self.stats.record_direct();
                info!("直连 {}:{}", dest.host(), dest.port());

                tokio::time::timeout(CONNECT_TIMEOUT, proxy_handler::connect_direct(orig)).await
            }
            ProxyAction::Proxy(target) => {
                self.stats.record_processed();
                self.stats.record_proxied();
                info!(
                    "经代理 {:?} {} 转发 {}:{}",
                    target.proxy_type,
                    target.addr,
                    dest.host(),
                    dest.port()
                );

                tokio::time::timeout(CONNECT_TIMEOUT, proxy_handler::open_via(target, &dest)).await
            }
            ProxyAction::Reject => {
                self.stats.record_processed();
                self.stats.record_rejected();
                info!("拒绝 {}:{}（动作 {}）", dest.host(), dest.port(), action_text);
                // 直接 drop，客户端会看到连接被关闭。
                return Ok(());
            }
        };

        let upstream = upstream.unwrap_or_else(|_| {
            Err(anyhow::anyhow!("建立连接超时（{} 秒）", CONNECT_TIMEOUT.as_secs()))
        });
        match upstream {
            Ok(upstream) => {
                self.recent.update(record_id, ConnectionStatus::Connected, None);
                self.splice(client, upstream, record_id).await;
            }
            Err(error) => {
                let reason = format!("{:#}", error);
                warn!("{} {}:{} 失败: {}", action_text, dest.host(), dest.port(), reason);
                self.recent.update(record_id, ConnectionStatus::Failed, Some(reason));
            }
        }

        Ok(())
    }

    async fn splice(&self, mut client: TcpStream, mut upstream: TcpStream, record_id: u64) {
        match tokio::io::copy_bidirectional(&mut client, &mut upstream).await {
            Ok((c2s, s2c)) => {
                debug!("连接结束：上行 {} 字节，下行 {} 字节", c2s, s2c);
                self.recent.update(record_id, ConnectionStatus::Closed, None);
            }
            Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => {
                // 浏览器取消冗余预连接、切换页面或广告屏蔽主动掐断连接时，
                // 写端会收到 Broken pipe，这属于正常断开，不标成红色失败。
                debug!("对端提前关闭连接（Broken pipe）");
                self.recent.update(record_id, ConnectionStatus::Closed, None);
            }
            Err(error) => {
                debug!("转发中断: {:?}", error);
                self.recent.update(
                    record_id,
                    ConnectionStatus::Failed,
                    Some(format!("传输中断：{}", error)),
                );
            }
        }
    }
}

fn describe(action: &ProxyAction) -> String {
    match action {
        ProxyAction::Direct => "直连".to_string(),
        ProxyAction::Reject => "拒绝".to_string(),
        ProxyAction::Proxy(target) => format!("代理 {:?}", target.proxy_type),
    }
}

/// 问内核这条连接原本的目标地址。
///
/// 连接是被 NAT 重定向过来的，套接字自己只知道中继的地址，
/// 原始目标要靠 `SO_ORIGINAL_DST` 从 conntrack 里取。
fn original_dst(stream: &TcpStream) -> Option<SocketAddr> {
    let fd = stream.as_raw_fd();
    let local = stream.local_addr().ok()?;

    if local.is_ipv4() {
        let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        let ret = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_IP,
                libc::SO_ORIGINAL_DST,
                &mut addr as *mut libc::sockaddr_in as *mut libc::c_void,
                &mut len,
            )
        };
        if ret != 0 {
            return None;
        }

        let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
        let port = u16::from_be(addr.sin_port);
        Some(SocketAddr::new(IpAddr::V4(ip), port))
    } else {
        let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        let ret = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_IPV6,
                libc::IP6T_SO_ORIGINAL_DST,
                &mut addr as *mut libc::sockaddr_in6 as *mut libc::c_void,
                &mut len,
            )
        };
        if ret != 0 {
            return None;
        }

        let ip = Ipv6Addr::from(addr.sin6_addr.s6_addr);
        let port = u16::from_be(addr.sin6_port);
        Some(SocketAddr::new(IpAddr::V6(ip), port))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use routetile_core::config::{NamedProxy, Rule, RuleAction};
    use routetile_core::MatchPattern;
    use routetile_core::ProxyType;
    use std::sync::atomic::{AtomicU16, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// 回显服务器：收到什么就吐回什么。
    async fn echo_server() -> SocketAddr {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 1024];
                    loop {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                if stream.write_all(&buf[..n]).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                });
            }
        });

        addr
    }

    fn base_config() -> routetile_core::Config {
        routetile_core::Config {
            proxies: Vec::new(),
            rules: Vec::new(),
            default_action: ProxyAction::Direct,
            socket_path: "/tmp/none.sock".into(),
            log_level: "error".into(),
            intercept: routetile_core::config::InterceptScope::Cgroup,
        }
    }

    /// 起一个中继，把 `orig` 当作这条连接的原始目标，返回客户端这一端。
    async fn client_through_relay(
        engine: RuleEngine,
        stats: SharedStats,
        orig: SocketAddr,
    ) -> TcpStream {
        client_through_relay_recorded(engine, stats, Recent::shared(), orig).await.0
    }

    async fn client_through_relay_recorded(
        engine: RuleEngine,
        stats: SharedStats,
        recent: Arc<Recent>,
        orig: SocketAddr,
    ) -> (TcpStream, tokio::task::JoinHandle<Result<()>>) {
        let relay = Relay::new(
            Arc::new(RwLock::new(engine)),
            stats,
            recent,
            DnsCache::shared(),
            0,
            Duration::from_millis(30),
            PathBuf::from("/sys/fs/cgroup/routetile"),
            routetile_core::config::InterceptScope::Cgroup,
        );

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let relay_addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(relay_addr).await.unwrap();
        let (relay_side, _) = listener.accept().await.unwrap();
        let task = tokio::spawn(async move { relay.handle_orig(relay_side, orig).await });

        (client, task)
    }

    async fn finish_relay(task: tokio::task::JoinHandle<Result<()>>) {
        tokio::time::timeout(Duration::from_secs(3), task)
            .await.expect("中继没有结束")
            .expect("中继任务异常退出")
            .expect("中继处理失败");
    }

    async fn roundtrip(mut client: TcpStream) -> Vec<u8> {
        client.write_all(b"ping-pong").await.unwrap();
        let mut buf = vec![0u8; 9];
        client.read_exact(&mut buf).await.unwrap();
        buf
    }

    #[tokio::test]
    async fn 直连路径真的搬运字节() {
        let target = echo_server().await;
        let stats = crate::stats::Stats::shared();

        let client = client_through_relay(
            RuleEngine::new(base_config()),
            Arc::clone(&stats),
            target,
        )
        .await;

        assert_eq!(roundtrip(client).await, b"ping-pong");
        assert_eq!(stats.snapshot().direct, 1);
        assert_eq!(stats.snapshot().proxied, 0);
    }

    #[tokio::test]
    async fn 直连记录从已连接变成已结束() {
        let target = echo_server().await;
        let recent = Recent::shared();
        let (mut client, task) = client_through_relay_recorded(
            RuleEngine::new(base_config()),
            crate::stats::Stats::shared(),
            Arc::clone(&recent),
            target,
        ).await;

        client.write_all(b"ping").await.unwrap();
        let mut response = [0; 4];
        tokio::time::timeout(Duration::from_secs(3), client.read_exact(&mut response))
            .await.unwrap().unwrap();
        assert_eq!(&response, b"ping");
        let records = recent.snapshot();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].status, ConnectionStatus::Connected);
        assert_eq!(records[0].error, None);

        client.shutdown().await.unwrap();
        drop(client);
        finish_relay(task).await;
        let records = recent.snapshot();
        assert_eq!(records.len(), 1, "更新状态不能重复添加记录");
        assert_eq!(records[0].status, ConnectionStatus::Closed);
        assert_eq!(records[0].error, None);
    }

    #[tokio::test]
    async fn 目标端口没监听时记录失败原因() {
        // 占着端口但不监听，避免别的并行测试抢到端口。
        let reserved = tokio::net::TcpSocket::new_v4().unwrap();
        reserved.bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        let target = reserved.local_addr().unwrap();
        let recent = Recent::shared();
        let (_client, task) = client_through_relay_recorded(
            RuleEngine::new(base_config()),
            crate::stats::Stats::shared(),
            Arc::clone(&recent),
            target,
        ).await;

        finish_relay(task).await;
        let records = recent.snapshot();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].status, ConnectionStatus::Failed);
        let reason = records[0].error.as_deref().expect("必须保留失败原因");
        assert!(reason.contains("直连失败"), "{}", reason);
        assert!(reason.contains("111"), "应该包含连接被拒绝的系统错误：{}", reason);
    }

    #[tokio::test]
    async fn 代理握手过程中显示连接中失败后保留原因() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let (deny_tx, deny_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut byte = [0; 1];
            while !request.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).await.unwrap();
                request.push(byte[0]);
            }
            ready_tx.send(()).unwrap();
            deny_rx.await.unwrap();
            stream.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                .await.unwrap();
        });
        let mut config = base_config();
        config.default_action = ProxyAction::Proxy(routetile_core::ProxyTarget {
            addr: proxy_addr,
            proxy_type: ProxyType::Http,
            auth: None,
        });
        let recent = Recent::shared();
        let (_client, task) = client_through_relay_recorded(
            RuleEngine::new(config),
            crate::stats::Stats::shared(),
            Arc::clone(&recent),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 443)),
        ).await;

        tokio::time::timeout(Duration::from_secs(3), ready_rx).await.unwrap().unwrap();
        let records = recent.snapshot();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].status, ConnectionStatus::Connecting);
        assert_eq!(records[0].error, None);

        deny_tx.send(()).unwrap();
        finish_relay(task).await;
        server.await.unwrap();
        let records = recent.snapshot();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].status, ConnectionStatus::Failed);
        assert!(records[0].error.as_deref().unwrap().contains("407"));
    }

    #[tokio::test]
    async fn 代理一直不响应时会超时失败() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buffer = [0; 1024];
            // 接收请求但一直不回复，直到中继超时关闭它。
            while stream.read(&mut buffer).await.unwrap() != 0 {}
        });
        let mut config = base_config();
        config.default_action = ProxyAction::Proxy(routetile_core::ProxyTarget {
            addr: proxy_addr,
            proxy_type: ProxyType::Http,
            auth: None,
        });
        let recent = Recent::shared();
        let (_client, task) = client_through_relay_recorded(
            RuleEngine::new(config),
            crate::stats::Stats::shared(),
            Arc::clone(&recent),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 443)),
        ).await;

        tokio::time::timeout(CONNECT_TIMEOUT + Duration::from_secs(3), task)
            .await.expect("超过建连时限仍没有返回")
            .expect("中继任务异常退出")
            .expect("中继处理失败");
        tokio::time::timeout(Duration::from_secs(3), server).await.unwrap().unwrap();
        let records = recent.snapshot();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].status, ConnectionStatus::Failed);
        assert!(records[0].error.as_deref().unwrap().contains("超时"));
    }

    #[tokio::test]
    async fn 传输被重置时不能显示正常结束() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let target = listener.local_addr().unwrap();
        let (reset_tx, reset_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 4];
            stream.read_exact(&mut request).await.unwrap();
            stream.write_all(&request).await.unwrap();
            reset_rx.await.unwrap();
            let linger = libc::linger { l_onoff: 1, l_linger: 0 };
            let result = unsafe {
                libc::setsockopt(
                    stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_LINGER,
                    &linger as *const libc::linger as *const libc::c_void,
                    std::mem::size_of::<libc::linger>() as libc::socklen_t,
                )
            };
            assert_eq!(result, 0);
            // SO_LINGER=0 让上游用重置报文结束，而不是正常关闭。
        });
        let recent = Recent::shared();
        let (mut client, task) = client_through_relay_recorded(
            RuleEngine::new(base_config()),
            crate::stats::Stats::shared(),
            Arc::clone(&recent),
            target,
        ).await;
        client.write_all(b"ping").await.unwrap();
        let mut response = [0; 4];
        tokio::time::timeout(Duration::from_secs(3), client.read_exact(&mut response))
            .await.unwrap().unwrap();
        assert_eq!(recent.snapshot()[0].status, ConnectionStatus::Connected);

        reset_tx.send(()).unwrap();
        finish_relay(task).await;
        server.await.unwrap();
        let records = recent.snapshot();
        assert_eq!(records[0].status, ConnectionStatus::Failed);
        assert!(records[0].error.as_deref().unwrap().contains("传输中断"));
    }

    /// 真实子进程连接到本地监听地址，验证连接记录能反查到正确程序。
    #[tokio::test]
    async fn 连接记录带着程序名和时间() {
        let recent = Recent::shared();
        let stats = crate::stats::Stats::shared();

        let mut config = base_config();
        config.intercept = routetile_core::config::InterceptScope::All;

        let relay = Arc::new(Relay::new(
            Arc::new(RwLock::new(RuleEngine::new(config))),
            stats,
            Arc::clone(&recent),
            DnsCache::shared(),
            0,
            Duration::from_millis(30),
            PathBuf::from("/sys/fs/cgroup/routetile"),
            routetile_core::config::InterceptScope::All,
        ));

        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let listen_port = listener.local_addr().unwrap().port();

        let mut client = std::process::Command::new("python3")
            .arg("-c")
            .arg(format!(
                "import socket,time\ns=socket.create_connection(('127.0.0.1',{listen_port}))\ntime.sleep(5)"
            ))
            .spawn()
            .expect("起不了客户端子进程");

        let target = listener.local_addr().unwrap();
        let (relay_side, _peer) = tokio::task::spawn_blocking(move || listener.accept().unwrap())
            .await
            .unwrap();
        relay_side.set_nonblocking(true).unwrap();
        let relay_side = TcpStream::from_std(relay_side).unwrap();

        tokio::spawn(async move {
            let _ = relay.handle_orig(relay_side, target).await;
        });

        let mut records = Vec::new();
        for _ in 0..100 {
            records = recent.snapshot();
            if !records.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let _ = client.kill();
        let _ = client.wait();

        assert_eq!(records.len(), 1, "应该记下一条连接");
        let record = &records[0];
        assert_eq!(record.info.pid, client.id(), "查到的进程不对");
        assert_eq!(
            record.info.process.as_deref(),
            Some("python3"),
            "程序名不对"
        );
        assert_eq!(record.time.len(), 8, "时间应该是 HH:MM:SS：{}", record.time);
    }

    #[tokio::test]
    async fn 拒绝规则会断掉连接() {
        let target = echo_server().await;
        let stats = crate::stats::Stats::shared();

        let mut config = base_config();
        config.default_action = ProxyAction::Reject;

        let recent = Recent::shared();
        let (mut client, task) = client_through_relay_recorded(
            RuleEngine::new(config), Arc::clone(&stats), Arc::clone(&recent), target,
        ).await;

        client.write_all(b"ping-pong").await.unwrap();
        let mut buf = vec![0u8; 9];
        // 连接被拒绝，读到 0 字节（EOF）或直接报错
        let read = client.read(&mut buf).await;
        match read {
            Ok(0) | Err(_) => {}
            Ok(n) => panic!("被拒绝的连接居然回了 {} 字节", n),
        }
        finish_relay(task).await;
        assert_eq!(stats.snapshot().rejected, 1);
        let records = recent.snapshot();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].status, ConnectionStatus::Rejected);
        assert_eq!(records[0].error, None, "按规则拒绝不是建连失败");
    }

    /// 假的 SOCKS5 服务器：握手后回显，并记录客户端请求的目标。
    async fn fake_socks5(record: Arc<std::sync::Mutex<(String, u16)>>, seen: Arc<AtomicU16>) -> SocketAddr {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let record = Arc::clone(&record);
                let seen = Arc::clone(&seen);

                tokio::spawn(async move {
                    // 问候
                    let mut head = [0u8; 2];
                    stream.read_exact(&mut head).await.ok()?;
                    let mut methods = vec![0u8; head[1] as usize];
                    stream.read_exact(&mut methods).await.ok()?;
                    stream.write_all(&[0x05, 0x00]).await.ok()?;

                    // 请求
                    let mut req = [0u8; 4];
                    stream.read_exact(&mut req).await.ok()?;
                    let host = match req[3] {
                        0x01 => {
                            let mut ip = [0u8; 4];
                            stream.read_exact(&mut ip).await.ok()?;
                            format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
                        }
                        0x03 => {
                            let mut len = [0u8; 1];
                            stream.read_exact(&mut len).await.ok()?;
                            let mut name = vec![0u8; len[0] as usize];
                            stream.read_exact(&mut name).await.ok()?;
                            String::from_utf8_lossy(&name).to_string()
                        }
                        _ => return None,
                    };
                    let mut port = [0u8; 2];
                    stream.read_exact(&mut port).await.ok()?;
                    let port = u16::from_be_bytes(port);

                    if let Ok(mut slot) = record.lock() {
                        *slot = (host, port);
                    }
                    seen.fetch_add(1, Ordering::Relaxed);

                    // 成功响应，绑定地址随便填
                    stream
                        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await
                        .ok()?;

                    // 之后回显
                    let mut buf = vec![0u8; 1024];
                    loop {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if stream.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    Some(())
                });
            }
        });

        addr
    }

    #[tokio::test]
    async fn 走代理路径真的搬运字节() {
        let target = echo_server().await;
        let record = Arc::new(std::sync::Mutex::new((String::new(), 0)));
        let seen = Arc::new(AtomicU16::new(0));
        let proxy_addr = fake_socks5(Arc::clone(&record), Arc::clone(&seen)).await;

        let stats = crate::stats::Stats::shared();

        let mut config = base_config();
        config.proxies.push(NamedProxy {
            name: "fake".into(),
            addr: proxy_addr,
            proxy_type: ProxyType::Socks5,
            auth: None,
        });
        config.rules.push(Rule {
            name: Some("测试走代理".into()),
            matches: vec![MatchPattern::Port(target.port())],
            action: RuleAction::Proxy {
                Proxy: "fake".into(),
            },
        });

        let recent = Recent::shared();
        let (client, task) = client_through_relay_recorded(
            RuleEngine::new(config), Arc::clone(&stats), Arc::clone(&recent), target,
        ).await;

        assert_eq!(roundtrip(client).await, b"ping-pong");
        finish_relay(task).await;
        let records = recent.snapshot();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].status, ConnectionStatus::Closed);
        assert_eq!(records[0].error, None);
        assert_eq!(stats.snapshot().proxied, 1);
        assert_eq!(seen.load(Ordering::Relaxed), 1, "假代理没被连上");

        let (host, port) = record.lock().unwrap().clone();
        assert_eq!(host, "127.0.0.1");
        assert_eq!(port, target.port(), "代理收到的目标端口不对");
    }

    /// 需要本机 127.0.0.1:7897 上有一个 HTTP 代理。
    ///
    /// 串联验证：嗅探 Host → 命中域名规则 → HTTP CONNECT → 双向搬运。
    #[tokio::test]
    #[ignore]
    async fn 真实_http_代理加域名嗅探() {
        let proxy_addr: SocketAddr = "127.0.0.1:7897".parse().unwrap();

        let ip = tokio::net::lookup_host("example.com:80")
            .await
            .unwrap()
            .find(|addr| addr.is_ipv4())
            .expect("解析 example.com 失败");

        let stats = crate::stats::Stats::shared();
        let mut config = base_config();
        config.proxies.push(NamedProxy {
            name: "local".into(),
            addr: proxy_addr,
            proxy_type: ProxyType::Http,
            auth: None,
        });
        config.rules.push(Rule {
            name: Some("example.com 走代理".into()),
            matches: vec![MatchPattern::DomainSuffix("example.com".into())],
            action: RuleAction::Proxy { Proxy: "local".into() },
        });

        let mut client = client_through_relay(RuleEngine::new(config), Arc::clone(&stats), ip).await;

        client
            .write_all(b"GET / HTTP/1.0\r\nHost: example.com\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();

        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(15), client.read(&mut buf))
            .await
            .expect("等响应超时")
            .expect("读响应失败");

        let text = String::from_utf8_lossy(&buf[..n]);
        assert!(
            text.starts_with("HTTP/1."),
            "响应不像 HTTP：{}",
            text.lines().next().unwrap_or("")
        );

        let snapshot = stats.snapshot();
        assert_eq!(snapshot.proxied, 1, "应该走代理，实际统计 {:?}", snapshot);
    }
}
