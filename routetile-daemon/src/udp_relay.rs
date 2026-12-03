//! 透明 UDP 中继（基于 Linux TPROXY）：
//!
//! 每收到一个被 nftables TPROXY 交付过来的 UDP 数据报：
//! 1. 通过 `recvmsg` + `IP_ORIGDSTADDR` / `IPV6_ORIGDSTADDR` 拿到客户端地址与原始目标地址
//! 2. 按 `(客户端地址, 原始目标)` 维护会话表，避免同一会话的后续包反复查规则或刷屏
//! 3. DNS 端口（53）解析查询域名并从响应里写入共享 DNS 缓存；其它 UDP 可借缓存命中域名规则
//! 4. 结合 `/proc/net/udp*` 反查归属进程，交规则引擎判定：
//!    - 直连：带 `SELF_MARK` 的 UDP 套接字直发目标
//!    - SOCKS5 代理：通过 `UDP ASSOCIATE` 封装转发（HTTP 代理不支持 UDP，会明确报错）
//!    - 拒绝：丢弃报文并在短冷却期内抑制重复刷屏
//! 5. 回包通过绑定原始目标地址且带 `IP_TRANSPARENT + SO_MARK` 的套接字原样送回客户端。

use crate::dns_cache::{self, DnsCache};
use crate::proc_lookup;
use crate::proxy_handler::{self, Target};
use crate::stats::{Recent, SharedStats};
use anyhow::{Context, Result};
use routetile_core::config::InterceptScope;
use routetile_core::types::ConnectionInfo;
use routetile_core::{
    ConnectionRecord, ConnectionStatus, Protocol, ProxyAction, ProxyTarget, ProxyType, RuleEngine,
};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, Interest};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

const IP_TRANSPARENT: libc::c_int = 19;
const IP_ORIGDSTADDR: libc::c_int = 20;
const IP_RECVORIGDSTADDR: libc::c_int = 20;
const IPV6_ORIGDSTADDR: libc::c_int = 74;
const IPV6_RECVORIGDSTADDR: libc::c_int = 74;
const IPV6_TRANSPARENT: libc::c_int = 75;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const DNS_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
const BLOCKED_COOLDOWN: Duration = Duration::from_secs(5);
const MAX_UDP_PACKET: usize = 65535;
const MAX_SESSIONS: usize = 2048;
const SESSION_QUEUE_CAP: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct SessionKey {
    client: SocketAddr,
    orig_dst: SocketAddr,
}

/// 回包发送通道抽象：生产走透明伪造源地址套接字，单测可替换为普通回包。
enum ReplyChannel {
    Transparent {
        client: SocketAddr,
        default_src: SocketAddr,
        default_sock: Option<UdpSocket>,
    },
    #[cfg(test)]
    TestChannel(mpsc::UnboundedSender<(SocketAddr, Vec<u8>)>),
}

impl ReplyChannel {
    fn transparent(client: SocketAddr, default_src: SocketAddr) -> Self {
        Self::Transparent {
            client,
            default_src,
            default_sock: None,
        }
    }

    async fn send(&mut self, src: SocketAddr, payload: &[u8]) -> Result<()> {
        match self {
            ReplyChannel::Transparent {
                client,
                default_src,
                default_sock,
            } => {
                if src == *default_src {
                    if default_sock.is_none() {
                        *default_sock = Some(
                            bind_transparent_reply(*default_src)
                                .with_context(|| format!("绑定透明回包地址 {} 失败", default_src))?,
                        );
                    }
                    if let Some(sock) = default_sock.as_ref() {
                        sock.send_to(payload, *client)
                            .await
                            .with_context(|| format!("透明回包到 {} 失败", client))?;
                    }
                } else {
                    let sock = bind_transparent_reply(src)
                        .with_context(|| format!("绑定透明回包地址 {} 失败", src))?;
                    sock.send_to(payload, *client)
                        .await
                        .with_context(|| format!("透明回包到 {} 失败", client))?;
                }
                Ok(())
            }
            #[cfg(test)]
            ReplyChannel::TestChannel(tx) => {
                let _ = tx.send((src, payload.to_vec()));
                Ok(())
            }
        }
    }
}

/// 透明 UDP 中继主体。
pub struct UdpRelay {
    engine: Arc<RwLock<RuleEngine>>,
    stats: SharedStats,
    recent: Arc<Recent>,
    dns_cache: Arc<DnsCache>,
    port: u16,
    cgroup: PathBuf,
    intercept: InterceptScope,
    sessions: Mutex<HashMap<SessionKey, mpsc::Sender<Vec<u8>>>>,
    idle_timeout: Duration,
}

impl UdpRelay {
    pub fn new(
        engine: Arc<RwLock<RuleEngine>>,
        stats: SharedStats,
        recent: Arc<Recent>,
        dns_cache: Arc<DnsCache>,
        port: u16,
        cgroup: PathBuf,
        intercept: InterceptScope,
    ) -> Self {
        Self {
            engine,
            stats,
            recent,
            dns_cache,
            port,
            cgroup,
            intercept,
            sessions: Mutex::new(HashMap::new()),
            idle_timeout: SESSION_IDLE_TIMEOUT,
        }
    }

    pub async fn run(self) -> Result<()> {
        let relay = Arc::new(self);

        let v4 = bind_tproxy_udp(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), relay.port))
            .with_context(|| format!("UDP 透明中继监听 127.0.0.1:{} 失败", relay.port))?;
        info!("UDP 透明中继监听 127.0.0.1:{}", relay.port);

        if let Ok(v6) = bind_tproxy_udp(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), relay.port))
        {
            info!("UDP 透明中继监听 [::1]:{}", relay.port);
            let task_relay = Arc::clone(&relay);
            tokio::spawn(async move {
                if let Err(err) = task_relay.recv_loop(v6).await {
                    warn!("IPv6 UDP 透明中继退出: {:#}", err);
                }
            });
        }

        relay.recv_loop(v4).await
    }

    async fn recv_loop(self: Arc<Self>, listener: UdpSocket) -> Result<()> {
        let mut buf = vec![0u8; MAX_UDP_PACKET];
        loop {
            let (n, client, orig_dst) = listener
                .async_io(Interest::READABLE, || {
                    recv_with_orig_dst(listener.as_raw_fd(), &mut buf)
                })
                .await?;
            let payload = buf[..n].to_vec();
            self.dispatch_datagram(
                client,
                orig_dst,
                payload,
                ReplyChannel::transparent(client, orig_dst),
            );
        }
    }

    /// 把单个 UDP 数据报路由到已有会话或新建会话。
    fn dispatch_datagram(
        self: &Arc<Self>,
        client: SocketAddr,
        orig_dst: SocketAddr,
        payload: Vec<u8>,
        reply: ReplyChannel,
    ) {
        let key = SessionKey { client, orig_dst };

        // 1. 尝试复用已有会话
        let existing = self
            .sessions
            .lock()
            .ok()
            .and_then(|map| map.get(&key).cloned());
        if let Some(tx) = existing {
            match tx.try_send(payload) {
                Ok(()) => return,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    debug!("UDP 会话队列已满，丢弃 1 个报文: {} -> {}", client, orig_dst);
                    return;
                }
                Err(mpsc::error::TrySendError::Closed(returned)) => {
                    // 会话刚过期，移除旧项后用退回的载荷建新会话
                    if let Ok(mut map) = self.sessions.lock() {
                        map.remove(&key);
                    }
                    self.spawn_session(key, returned, reply);
                    return;
                }
            }
        }

        // 2. 创建新会话
        self.spawn_session(key, payload, reply);
    }

    fn spawn_session(
        self: &Arc<Self>,
        key: SessionKey,
        first_payload: Vec<u8>,
        reply: ReplyChannel,
    ) {
        let (tx, rx) = mpsc::channel(SESSION_QUEUE_CAP);
        {
            let Ok(mut map) = self.sessions.lock() else {
                return;
            };
            if map.len() >= MAX_SESSIONS {
                warn!("UDP 并发会话已达上限 {}，丢弃新会话 {} -> {}", MAX_SESSIONS, key.client, key.orig_dst);
                return;
            }
            map.insert(key, tx.clone());
        }

        if tx.try_send(first_payload).is_err() {
            if let Ok(mut map) = self.sessions.lock() {
                map.remove(&key);
            }
            return;
        }

        let relay = Arc::clone(self);
        tokio::spawn(async move {
            relay.run_session(key, rx, reply).await;
            if let Ok(mut map) = relay.sessions.lock() {
                // 只有仍指向本会话时才移除，避免误删刚替换的新会话
                if let Some(current) = map.get(&key) {
                    if current.same_channel(&tx) {
                        map.remove(&key);
                    }
                }
            }
        });
    }

    async fn run_session(
        &self,
        key: SessionKey,
        mut rx: mpsc::Receiver<Vec<u8>>,
        mut reply: ReplyChannel,
    ) {
        let Some(first_payload) = rx.recv().await else {
            return;
        };

        let is_dns = key.orig_dst.port() == 53;

        // 1. 尝试识别域名：DNS 查询从请求报文读；其它 UDP 总是查 DNS 缓存
        //    （即使规则没写域名条件，传域名给 SOCKS5 代理远程解析也能避免 IPv6 节点不通或 DNS 污染）
        let dns_query_domain = if is_dns {
            dns_cache::parse_query_name(&first_payload)
        } else {
            None
        };
        let cached_domain = if !is_dns {
            self.dns_cache.lookup(key.orig_dst.ip())
        } else {
            None
        };

        let display_host = dns_query_domain
            .clone()
            .or_else(|| cached_domain.clone())
            .unwrap_or_else(|| key.orig_dst.ip().to_string());

        // DNS 报文发往 SOCKS5 时目标必须是 DNS 服务器本身 IP，不能把被查询的域名当成目标服务器。
        let socks5_target = if !is_dns {
            match &cached_domain {
                Some(host) => Target::Name {
                    host: host.clone(),
                    port: key.orig_dst.port(),
                },
                None => proxy_handler::ip_target(key.orig_dst.ip(), key.orig_dst.port()),
            }
        } else {
            proxy_handler::ip_target(key.orig_dst.ip(), key.orig_dst.port())
        };

        // 2. 在阻塞线程池里反查归属进程，避免阻塞 Tokio 异步转发线程
        let intercept = self.intercept;
        let cgroup = self.cgroup.clone();
        let (pid, process, exe, ancestors) = tokio::task::spawn_blocking(move || {
            let owner = match intercept {
                InterceptScope::Cgroup => {
                    let candidates = proc_lookup::cgroup_pids(&cgroup);
                    proc_lookup::owner_of_udp_connection(key.client, key.orig_dst, &candidates)
                }
                InterceptScope::All => {
                    proc_lookup::owner_of_udp_connection_anywhere(key.client, key.orig_dst)
                }
            };
            match owner.and_then(proc_lookup::process_info) {
                Some(info) => (owner.unwrap_or(0), Some(info.name), info.exe, info.ancestors),
                None => (0, None, None, Vec::new()),
            }
        })
        .await
        .unwrap_or((0, None, None, Vec::new()));

        let conn = ConnectionInfo {
            destination: display_host.clone(),
            ip: Some(key.orig_dst.ip()),
            port: key.orig_dst.port(),
            pid,
            process,
            exe,
            ancestors,
            protocol: Protocol::Udp,
        };

        // 3. 规则匹配
        let rule_match = match self.engine.read() {
            Ok(engine) => engine.match_connection(&conn),
            Err(_) => {
                warn!("规则引擎锁已损坏，丢弃 UDP 会话");
                return;
            }
        };

        let action_text = describe(&rule_match.action);
        let record_id = self.recent.push(ConnectionRecord {
            info: conn,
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

        let idle_timeout = if is_dns {
            self.idle_timeout.min(DNS_IDLE_TIMEOUT)
        } else {
            self.idle_timeout
        };

        match rule_match.action {
            ProxyAction::Reject => {
                self.stats.record_processed();
                self.stats.record_rejected();
                info!("拒绝 UDP {}:{}", display_host, key.orig_dst.port());
                // 短暂保留会话吸收客户端重试包，避免连接记录表被同一目标刷屏
                drain_briefly(&mut rx, BLOCKED_COOLDOWN).await;
            }
            ProxyAction::Direct => {
                self.stats.record_processed();
                self.stats.record_direct();
                info!("直连 UDP {}:{}", display_host, key.orig_dst.port());
                self.run_direct(
                    key,
                    first_payload,
                    &mut rx,
                    &mut reply,
                    record_id,
                    is_dns,
                    idle_timeout,
                )
                .await;
            }
            ProxyAction::Proxy(target) => {
                self.stats.record_processed();
                self.stats.record_proxied();
                match target.proxy_type {
                    ProxyType::Socks5 => {
                        info!(
                            "经 SOCKS5 {} 转发 UDP {}:{}",
                            target.addr,
                            display_host,
                            key.orig_dst.port()
                        );
                        self.run_socks5(
                            key,
                            target,
                            socks5_target,
                            first_payload,
                            &mut rx,
                            &mut reply,
                            record_id,
                            is_dns,
                            idle_timeout,
                        )
                        .await;
                    }
                    ProxyType::Http => {
                        let reason = "HTTP 代理不支持 UDP 转发，请改用 SOCKS5 代理".to_string();
                        warn!(
                            "UDP {}:{} 命中 HTTP 代理 {}：{}",
                            display_host,
                            key.orig_dst.port(),
                            target.addr,
                            reason
                        );
                        self.recent
                            .update(record_id, ConnectionStatus::Failed, Some(reason));
                        drain_briefly(&mut rx, BLOCKED_COOLDOWN).await;
                    }
                }
            }
        }
    }

    async fn run_direct(
        &self,
        key: SessionKey,
        first_payload: Vec<u8>,
        rx: &mut mpsc::Receiver<Vec<u8>>,
        reply: &mut ReplyChannel,
        record_id: u64,
        is_dns: bool,
        idle_timeout: Duration,
    ) {
        let upstream = match proxy_handler::bind_marked_udp(key.orig_dst.is_ipv4()) {
            Ok(sock) => sock,
            Err(err) => {
                self.recent.update(
                    record_id,
                    ConnectionStatus::Failed,
                    Some(format!("创建直连 UDP 套接字失败：{}", err)),
                );
                return;
            }
        };

        if let Err(err) = upstream.connect(key.orig_dst).await {
            self.recent.update(
                record_id,
                ConnectionStatus::Failed,
                Some(format!("直连 UDP 失败：{}", err)),
            );
            return;
        }

        if let Err(err) = upstream.send(&first_payload).await {
            self.recent.update(
                record_id,
                ConnectionStatus::Failed,
                Some(format!("发送 UDP 报文失败：{}", err)),
            );
            return;
        }

        self.recent
            .update(record_id, ConnectionStatus::Connected, None);

        let mut buf = vec![0u8; MAX_UDP_PACKET];
        loop {
            tokio::select! {
                maybe_pkt = rx.recv() => {
                    let Some(pkt) = maybe_pkt else {
                        self.recent.update(record_id, ConnectionStatus::Closed, None);
                        return;
                    };
                    if let Err(err) = upstream.send(&pkt).await {
                        self.recent.update(
                            record_id,
                            ConnectionStatus::Failed,
                            Some(format!("发送 UDP 失败：{}", err)),
                        );
                        return;
                    }
                }
                recv_res = upstream.recv(&mut buf) => {
                    match recv_res {
                        Ok(n) => {
                            let payload = &buf[..n];
                            if is_dns {
                                self.dns_cache.record_from_response(payload);
                            }
                            if let Err(err) = reply.send(key.orig_dst, payload).await {
                                debug!("UDP 直连回包失败: {:#}", err);
                                self.recent.update(
                                    record_id,
                                    ConnectionStatus::Failed,
                                    Some(format!("回包失败：{:#}", err)),
                                );
                                return;
                            }
                        }
                        Err(err) => {
                            self.recent.update(
                                record_id,
                                ConnectionStatus::Failed,
                                Some(format!("接收 UDP 失败：{}", err)),
                            );
                            return;
                        }
                    }
                }
                _ = tokio::time::sleep(idle_timeout) => {
                    self.recent.update(record_id, ConnectionStatus::Closed, None);
                    return;
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_socks5(
        &self,
        key: SessionKey,
        proxy: ProxyTarget,
        dest: Target,
        first_payload: Vec<u8>,
        rx: &mut mpsc::Receiver<Vec<u8>>,
        reply: &mut ReplyChannel,
        record_id: u64,
        is_dns: bool,
        idle_timeout: Duration,
    ) {
        let assoc = match tokio::time::timeout(
            CONNECT_TIMEOUT,
            proxy_handler::open_socks5_udp(&proxy),
        )
        .await
        {
            Ok(Ok(assoc)) => assoc,
            Ok(Err(err)) => {
                let reason = format!("{:#}", err);
                warn!("SOCKS5 UDP 建立失败: {}", reason);
                self.recent
                    .update(record_id, ConnectionStatus::Failed, Some(reason));
                return;
            }
            Err(_) => {
                self.recent.update(
                    record_id,
                    ConnectionStatus::Failed,
                    Some(format!("建立 SOCKS5 UDP 超时（{} 秒）", CONNECT_TIMEOUT.as_secs())),
                );
                return;
            }
        };

        let mut control = assoc.control;
        let upstream = assoc.socket;
        debug!(
            "UDP 会话 {} -> {} 使用 SOCKS5 中继 {}",
            key.client, key.orig_dst, assoc.relay_addr
        );

        let encoded = match proxy_handler::encode_socks5_udp(&dest, &first_payload) {
            Ok(pkt) => pkt,
            Err(err) => {
                self.recent.update(
                    record_id,
                    ConnectionStatus::Failed,
                    Some(format!("封装 SOCKS5 UDP 失败：{:#}", err)),
                );
                return;
            }
        };
        if let Err(err) = upstream.send(&encoded).await {
            self.recent.update(
                record_id,
                ConnectionStatus::Failed,
                Some(format!("发送 SOCKS5 UDP 失败：{}", err)),
            );
            return;
        }

        self.recent
            .update(record_id, ConnectionStatus::Connected, None);

        let mut buf = vec![0u8; MAX_UDP_PACKET];
        let mut ctrl_buf = [0u8; 16];
        // 若我们按域名发给代理做远程解析，代理回包源 IP 可能与客户端本地解析的 IP 不同，
        // 统一以客户端原本访问的 orig_dst 作为回包源，确保已 connect 的 QUIC/UDP 套接字能收下。
        let rewrite_src_to_orig = matches!(dest, Target::Name { .. });

        loop {
            tokio::select! {
                maybe_pkt = rx.recv() => {
                    let Some(pkt) = maybe_pkt else {
                        self.recent.update(record_id, ConnectionStatus::Closed, None);
                        return;
                    };
                    match proxy_handler::encode_socks5_udp(&dest, &pkt) {
                        Ok(encoded) => {
                            if let Err(err) = upstream.send(&encoded).await {
                                self.recent.update(
                                    record_id,
                                    ConnectionStatus::Failed,
                                    Some(format!("发送 SOCKS5 UDP 失败：{}", err)),
                                );
                                return;
                            }
                        }
                        Err(err) => {
                            debug!("跳过非法 SOCKS5 UDP 报文: {:#}", err);
                        }
                    }
                }
                recv_res = upstream.recv(&mut buf) => {
                    match recv_res {
                        Ok(n) => {
                            match proxy_handler::decode_socks5_udp(&buf[..n]) {
                                Ok((src_target, payload)) => {
                                    if is_dns {
                                        self.dns_cache.record_from_response(payload);
                                    }
                                    let reply_src = if rewrite_src_to_orig {
                                        key.orig_dst
                                    } else {
                                        match src_target {
                                            Target::Ip(addr)
                                                if addr.is_ipv4() == key.client.is_ipv4() =>
                                            {
                                                addr
                                            }
                                            _ => key.orig_dst,
                                        }
                                    };
                                    if let Err(err) = reply.send(reply_src, payload).await {
                                        debug!("SOCKS5 UDP 回包失败: {:#}", err);
                                        self.recent.update(
                                            record_id,
                                            ConnectionStatus::Failed,
                                            Some(format!("回包失败：{:#}", err)),
                                        );
                                        return;
                                    }
                                }
                                Err(err) => {
                                    debug!("忽略异常 SOCKS5 UDP 回包: {:#}", err);
                                }
                            }
                        }
                        Err(err) => {
                            self.recent.update(
                                record_id,
                                ConnectionStatus::Failed,
                                Some(format!("接收 SOCKS5 UDP 失败：{}", err)),
                            );
                            return;
                        }
                    }
                }
                ctrl_res = control.read(&mut ctrl_buf) => {
                    match ctrl_res {
                        Ok(0) | Err(_) => {
                            self.recent.update(
                                record_id,
                                ConnectionStatus::Failed,
                                Some("SOCKS5 UDP 控制连接已断开".to_string()),
                            );
                            return;
                        }
                        Ok(_) => {}
                    }
                }
                _ = tokio::time::sleep(idle_timeout) => {
                    self.recent.update(record_id, ConnectionStatus::Closed, None);
                    return;
                }
            }
        }
    }
}

async fn drain_briefly(rx: &mut mpsc::Receiver<Vec<u8>>, duration: Duration) {
    let deadline = tokio::time::Instant::now() + duration;
    loop {
        tokio::select! {
            res = rx.recv() => {
                if res.is_none() {
                    return;
                }
            }
            _ = tokio::time::sleep_until(deadline) => return,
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

/// 创建并绑定 TPROXY UDP 监听套接字（设置 IP_TRANSPARENT + RECVORIGDSTADDR）。
pub(crate) fn bind_tproxy_udp(addr: SocketAddr) -> io::Result<UdpSocket> {
    let domain = if addr.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    let raw = unsafe {
        libc::socket(
            domain,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    set_sockopt_int(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
    if addr.is_ipv4() {
        set_sockopt_int(fd.as_raw_fd(), libc::SOL_IP, IP_TRANSPARENT, 1)?;
        set_sockopt_int(fd.as_raw_fd(), libc::SOL_IP, IP_RECVORIGDSTADDR, 1)?;
    } else {
        set_sockopt_int(fd.as_raw_fd(), libc::SOL_IPV6, libc::IPV6_V6ONLY, 1)?;
        set_sockopt_int(fd.as_raw_fd(), libc::SOL_IPV6, IPV6_TRANSPARENT, 1)?;
        set_sockopt_int(fd.as_raw_fd(), libc::SOL_IPV6, IPV6_RECVORIGDSTADDR, 1)?;
    }

    bind_raw_addr(fd.as_raw_fd(), addr)?;

    let std_sock = std::net::UdpSocket::from(fd);
    UdpSocket::from_std(std_sock)
}

/// 创建用于把 UDP 回包送回客户端的透明套接字（伪造源地址为原始远端，并打 SELF_MARK 防回环）。
pub(crate) fn bind_transparent_reply(src: SocketAddr) -> io::Result<UdpSocket> {
    let domain = if src.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    let raw = unsafe {
        libc::socket(
            domain,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    set_sockopt_int(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
    set_sockopt_int(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEPORT, 1)?;
    proxy_handler::set_self_mark(fd.as_raw_fd());

    if src.is_ipv4() {
        set_sockopt_int(fd.as_raw_fd(), libc::SOL_IP, IP_TRANSPARENT, 1)?;
    } else {
        set_sockopt_int(fd.as_raw_fd(), libc::SOL_IPV6, libc::IPV6_V6ONLY, 1)?;
        set_sockopt_int(fd.as_raw_fd(), libc::SOL_IPV6, IPV6_TRANSPARENT, 1)?;
    }

    bind_raw_addr(fd.as_raw_fd(), src)?;

    let std_sock = std::net::UdpSocket::from(fd);
    UdpSocket::from_std(std_sock)
}

fn set_sockopt_int(
    fd: libc::c_int,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    let ret = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            &value as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if ret != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn bind_raw_addr(fd: libc::c_int, addr: SocketAddr) -> io::Result<()> {
    let ret = match addr {
        SocketAddr::V4(v4) => {
            let sin = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            unsafe {
                libc::bind(
                    fd,
                    &sin as *const libc::sockaddr_in as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
        }
        SocketAddr::V6(v6) => {
            let sin6 = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                },
                sin6_scope_id: v6.scope_id(),
            };
            unsafe {
                libc::bind(
                    fd,
                    &sin6 as *const libc::sockaddr_in6 as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    };
    if ret != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[repr(C, align(8))]
struct ControlBuf([u8; 128]);

/// 通过 `recvmsg` 读取一个 UDP 报文，同时从控制消息里提取 TPROXY 保留的原始目标地址。
pub(crate) fn recv_with_orig_dst(
    fd: libc::c_int,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, SocketAddr)> {
    let mut name: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };
    let mut control = ControlBuf([0u8; 128]);
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = &mut name as *mut libc::sockaddr_storage as *mut libc::c_void;
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.0.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = control.0.len();

    let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }

    let client = sockaddr_storage_to_addr(&name)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "无法解析 UDP 客户端地址"))?;

    let mut orig_dst = None;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            let level = (*cmsg).cmsg_level;
            let ty = (*cmsg).cmsg_type;
            if level == libc::SOL_IP && ty == IP_ORIGDSTADDR {
                let data = libc::CMSG_DATA(cmsg) as *const libc::sockaddr_in;
                let sin = std::ptr::read_unaligned(data);
                let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                let port = u16::from_be(sin.sin_port);
                orig_dst = Some(SocketAddr::new(IpAddr::V4(ip), port));
                break;
            } else if level == libc::SOL_IPV6 && ty == IPV6_ORIGDSTADDR {
                let data = libc::CMSG_DATA(cmsg) as *const libc::sockaddr_in6;
                let sin6 = std::ptr::read_unaligned(data);
                let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                let port = u16::from_be(sin6.sin6_port);
                orig_dst = Some(SocketAddr::new(IpAddr::V6(ip), port));
                break;
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }

    let orig_dst = orig_dst.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "UDP 报文缺少 IP_ORIGDSTADDR 控制信息",
        )
    })?;

    Ok((n as usize, client, orig_dst))
}

fn sockaddr_storage_to_addr(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
    match storage.ss_family as libc::c_int {
        libc::AF_INET => {
            let sin = unsafe {
                std::ptr::read_unaligned(storage as *const libc::sockaddr_storage as *const libc::sockaddr_in)
            };
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            let port = u16::from_be(sin.sin_port);
            Some(SocketAddr::new(IpAddr::V4(ip), port))
        }
        libc::AF_INET6 => {
            let sin6 = unsafe {
                std::ptr::read_unaligned(storage as *const libc::sockaddr_storage as *const libc::sockaddr_in6)
            };
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be(sin6.sin6_port);
            Some(SocketAddr::new(IpAddr::V6(ip), port))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use routetile_core::config::{NamedProxy, Rule, RuleAction};
    use routetile_core::MatchPattern;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    fn base_config() -> routetile_core::Config {
        routetile_core::Config {
            proxies: Vec::new(),
            rules: Vec::new(),
            default_action: ProxyAction::Direct,
            socket_path: "/tmp/none.sock".into(),
            log_level: "error".into(),
            intercept: InterceptScope::Cgroup,
        }
    }

    fn make_relay(
        engine: RuleEngine,
        stats: SharedStats,
        recent: Arc<Recent>,
        dns_cache: Arc<DnsCache>,
    ) -> Arc<UdpRelay> {
        let mut relay = UdpRelay::new(
            Arc::new(RwLock::new(engine)),
            stats,
            recent,
            dns_cache,
            0,
            PathBuf::from("/sys/fs/cgroup/routetile"),
            InterceptScope::Cgroup,
        );
        relay.idle_timeout = Duration::from_millis(300);
        Arc::new(relay)
    }

    #[tokio::test]
    async fn udp_直连双向收发并记账() {
        let echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            if let Ok((n, peer)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], peer).await;
            }
        });

        let stats = crate::stats::Stats::shared();
        let recent = Recent::shared();
        let relay = make_relay(
            RuleEngine::new(base_config()),
            Arc::clone(&stats),
            Arc::clone(&recent),
            DnsCache::shared(),
        );

        let (reply_tx, mut reply_rx) = mpsc::unbounded_channel();
        let fake_client = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 55555);
        relay.dispatch_datagram(
            fake_client,
            echo_addr,
            b"hello-direct-udp".to_vec(),
            ReplyChannel::TestChannel(reply_tx),
        );

        let (src, payload) = tokio::time::timeout(Duration::from_secs(2), reply_rx.recv())
            .await
            .expect("等待 UDP 回包超时")
            .expect("回包通道已关闭");
        assert_eq!(src, echo_addr);
        assert_eq!(payload, b"hello-direct-udp");

        let snap = stats.snapshot();
        assert_eq!(snap.direct, 1);
        let records = recent.snapshot();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].info.protocol, Protocol::Udp);
        assert_eq!(records[0].status, ConnectionStatus::Connected);
    }

    #[tokio::test]
    async fn udp_经_socks5_代理转发完整闭环() {
        // 真实上游 UDP 回显服务器
        let target_srv = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let target_addr = target_srv.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            if let Ok((n, peer)) = target_srv.recv_from(&mut buf).await {
                let mut out = b"echo:".to_vec();
                out.extend_from_slice(&buf[..n]);
                let _ = target_srv.send_to(&out, peer).await;
            }
        });

        // 模拟 SOCKS5 服务器（支持 UDP ASSOCIATE）
        let tcp_srv = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy_addr = tcp_srv.local_addr().unwrap();
        let udp_srv = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let udp_srv_port = udp_srv.local_addr().unwrap().port();

        tokio::spawn(async move {
            let (mut ctrl, _) = tcp_srv.accept().await.unwrap();
            let mut hello = [0u8; 3];
            ctrl.read_exact(&mut hello).await.unwrap();
            ctrl.write_all(&[0x05, 0x00]).await.unwrap();

            let mut req = [0u8; 10];
            ctrl.read_exact(&mut req).await.unwrap();
            let mut resp = vec![0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1];
            resp.extend_from_slice(&udp_srv_port.to_be_bytes());
            ctrl.write_all(&resp).await.unwrap();

            // 收到封装的 UDP 包，解包转发给真实目标，再封装回发
            let mut buf = [0u8; 2048];
            let (n, client_udp) = udp_srv.recv_from(&mut buf).await.unwrap();
            let (dest, payload) = proxy_handler::decode_socks5_udp(&buf[..n]).unwrap();
            let Target::Ip(real_dst) = dest else {
                panic!("测试期望 IP 目标");
            };
            let forward = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            forward.send_to(payload, real_dst).await.unwrap();
            let mut back = [0u8; 2048];
            let (rn, from) = forward.recv_from(&mut back).await.unwrap();
            let wrapped =
                proxy_handler::encode_socks5_udp(&proxy_handler::ip_target(from.ip(), from.port()), &back[..rn])
                    .unwrap();
            udp_srv.send_to(&wrapped, client_udp).await.unwrap();

            let mut hold = [0u8; 1];
            let _ = ctrl.read(&mut hold).await;
        });

        let mut cfg = base_config();
        cfg.proxies.push(NamedProxy {
            name: "s5".into(),
            addr: proxy_addr,
            proxy_type: ProxyType::Socks5,
            auth: None,
        });
        cfg.rules.push(Rule {
            name: Some("走 SOCKS5".into()),
            matches: vec![MatchPattern::Port(target_addr.port())],
            action: RuleAction::Proxy { Proxy: "s5".into() },
        });

        let stats = crate::stats::Stats::shared();
        let recent = Recent::shared();
        let relay = make_relay(
            RuleEngine::new(cfg),
            Arc::clone(&stats),
            Arc::clone(&recent),
            DnsCache::shared(),
        );

        let (reply_tx, mut reply_rx) = mpsc::unbounded_channel();
        relay.dispatch_datagram(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 55556),
            target_addr,
            b"quic-data".to_vec(),
            ReplyChannel::TestChannel(reply_tx),
        );

        let (src, payload) = tokio::time::timeout(Duration::from_secs(2), reply_rx.recv())
            .await
            .expect("等待 SOCKS5 UDP 回包超时")
            .expect("回包通道已关闭");
        assert_eq!(src, target_addr);
        assert_eq!(payload, b"echo:quic-data");
        assert_eq!(stats.snapshot().proxied, 1);
    }

    #[tokio::test]
    async fn udp_命中_http_代理时明确报错而不是静默失败() {
        let mut cfg = base_config();
        cfg.proxies.push(NamedProxy {
            name: "http-only".into(),
            addr: "127.0.0.1:7897".parse().unwrap(),
            proxy_type: ProxyType::Http,
            auth: None,
        });
        cfg.rules.push(Rule {
            name: Some("走 HTTP".into()),
            matches: vec![MatchPattern::Port(443)],
            action: RuleAction::Proxy {
                Proxy: "http-only".into(),
            },
        });

        let stats = crate::stats::Stats::shared();
        let recent = Recent::shared();
        let relay = make_relay(
            RuleEngine::new(cfg),
            Arc::clone(&stats),
            Arc::clone(&recent),
            DnsCache::shared(),
        );

        let (reply_tx, _reply_rx) = mpsc::unbounded_channel();
        relay.dispatch_datagram(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 55557),
            "8.8.8.8:443".parse().unwrap(),
            b"quic".to_vec(),
            ReplyChannel::TestChannel(reply_tx),
        );

        tokio::time::sleep(Duration::from_millis(80)).await;
        let records = recent.snapshot();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].info.protocol, Protocol::Udp);
        assert_eq!(records[0].status, ConnectionStatus::Failed);
        assert!(
            records[0]
                .error
                .as_deref()
                .unwrap_or("")
                .contains("SOCKS5"),
            "失败原因应提示改用 SOCKS5: {:?}",
            records[0].error
        );
    }

    #[tokio::test]
    async fn udp_借助_dns_缓存命中域名规则() {
        let dns_cache = DnsCache::shared();
        dns_cache.insert(
            IpAddr::V4(Ipv4Addr::new(142, 250, 1, 1)),
            "www.google.com".into(),
            300,
        );

        let mut cfg = base_config();
        cfg.rules.push(Rule {
            name: Some("拒绝 Google".into()),
            matches: vec![MatchPattern::DomainSuffix("google.com".into())],
            action: RuleAction::Simple("Reject".into()),
        });

        let stats = crate::stats::Stats::shared();
        let recent = Recent::shared();
        let relay = make_relay(
            RuleEngine::new(cfg),
            Arc::clone(&stats),
            Arc::clone(&recent),
            dns_cache,
        );

        let (reply_tx, _reply_rx) = mpsc::unbounded_channel();
        relay.dispatch_datagram(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 55558),
            "142.250.1.1:443".parse().unwrap(),
            b"quic-init".to_vec(),
            ReplyChannel::TestChannel(reply_tx),
        );

        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(stats.snapshot().rejected, 1);
        let records = recent.snapshot();
        assert_eq!(records[0].info.destination, "www.google.com");
        assert_eq!(records[0].rule_name.as_deref(), Some("拒绝 Google"));
        assert_eq!(records[0].status, ConnectionStatus::Rejected);
    }

    /// 联调本机 127.0.0.1:7897 的 SOCKS5 UDP ASSOCIATE：
    /// 真实向 8.8.8.8:53 发起 github.com DNS 查询，验证回包并写入 DnsCache。
    #[tokio::test]
    #[ignore]
    async fn 真实_socks5_代理转发_udp_dns_并写入缓存() {
        let mut cfg = base_config();
        cfg.proxies.push(NamedProxy {
            name: "clash".into(),
            addr: "127.0.0.1:7897".parse().unwrap(),
            proxy_type: ProxyType::Socks5,
            auth: None,
        });
        cfg.rules.push(Rule {
            name: Some("GitHub 走代理".into()),
            matches: vec![MatchPattern::DomainSuffix("github.com".into())],
            action: RuleAction::Proxy {
                Proxy: "clash".into(),
            },
        });

        let stats = crate::stats::Stats::shared();
        let recent = Recent::shared();
        let dns_cache = DnsCache::shared();
        let mut relay = UdpRelay::new(
            Arc::new(RwLock::new(RuleEngine::new(cfg))),
            Arc::clone(&stats),
            Arc::clone(&recent),
            Arc::clone(&dns_cache),
            0,
            PathBuf::from("/sys/fs/cgroup/routetile"),
            InterceptScope::Cgroup,
        );
        relay.idle_timeout = Duration::from_secs(5);
        let relay = Arc::new(relay);

        // 构造标准 DNS A 查询：github.com
        let mut query = vec![
            0xab, 0xcd, // ID
            0x01, 0x00, // RD=1
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in ["github", "com"] {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.push(0x00);
        query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN

        let (reply_tx, mut reply_rx) = mpsc::unbounded_channel();
        let dns_server: SocketAddr = "8.8.8.8:53".parse().unwrap();
        relay.dispatch_datagram(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 55599),
            dns_server,
            query,
            ReplyChannel::TestChannel(reply_tx),
        );

        let (src, payload) = tokio::time::timeout(Duration::from_secs(10), reply_rx.recv())
            .await
            .expect("等待真实 SOCKS5 UDP DNS 回包超时（请确认 127.0.0.1:7897 开启了 SOCKS5 UDP）")
            .expect("回包通道关闭");

        let (domain, answers) = dns_cache::parse_response_records(&payload)
            .expect("收到的不是有效的 DNS A 响应");
        println!(
            "SOCKS5 UDP DNS 响应来源: {}，域名: {}，解析记录: {:?}",
            src, domain, answers
        );
        assert_eq!(domain, "github.com");
        assert!(!answers.is_empty());

        let first_ip = answers[0].0;
        assert_eq!(
            dns_cache.lookup(first_ip).as_deref(),
            Some("github.com"),
            "DNS 响应应自动写入共享缓存"
        );
        let records = recent.snapshot();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].info.protocol, Protocol::Udp);
        assert_eq!(records[0].info.destination, "github.com");
        assert_eq!(records[0].rule_name.as_deref(), Some("GitHub 走代理"));
        assert_eq!(records[0].status, ConnectionStatus::Connected);
    }
}
