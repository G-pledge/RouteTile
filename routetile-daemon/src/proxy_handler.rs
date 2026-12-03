//! 用户态代理客户端：直连、SOCKS5、HTTP CONNECT。
//!
//! 自己写而不是用现成库，是因为需要在 socket 上打 SO_MARK 标记，
//! 否则中继自己发出的连接会被防火墙规则再引回自己，直接绕成死循环。

use anyhow::{Context, Result};
use routetile_core::{ProxyTarget, ProxyType};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tracing::debug;

/// 给自家 socket 打的标记（ASCII "RT"）。
///
/// 防火墙规则里第一条就是 `meta mark 0x5254 return`，
/// 所以带这个标记的连接永远不会被重定向回来。
pub const SELF_MARK: u32 = 0x5254;

/// 连接目标：有域名时优先用域名，让代理端做远程解析。
#[derive(Debug, Clone)]
pub enum Target {
    /// 已知 IP（规则只按 IP 匹配时）
    Ip(SocketAddr),
    /// 知道域名（TLS SNI 或 HTTP Host 嗅探到）
    Name { host: String, port: u16 },
}

impl Target {
    pub fn host(&self) -> String {
        match self {
            Target::Ip(addr) => addr.ip().to_string(),
            Target::Name { host, .. } => host.clone(),
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            Target::Ip(addr) => addr.port(),
            Target::Name { port, .. } => *port,
        }
    }

    /// `host:port`，HTTP CONNECT 请求行用。
    fn authority(&self) -> String {
        match self {
            Target::Ip(addr) => addr.to_string(),
            Target::Name { host, port } => format!("{}:{}", host, port),
        }
    }
}

/// 按规则动作打开到目标的上游连接。
pub async fn open_via(target: &routetile_core::ProxyTarget, dest: &Target) -> Result<TcpStream> {
    match target.proxy_type {
        ProxyType::Socks5 => socks5_connect(target, dest).await,
        ProxyType::Http => http_connect(target, dest).await,
    }
}

/// 直连（同样要打标记，否则自己就被自己的规则拦住了）。
pub async fn connect_direct(addr: SocketAddr) -> Result<TcpStream> {
    connect_marked(addr).await.context("直连失败")
}

/// 给套接字打上 SELF_MARK 标记（防回环）。
pub fn set_self_mark(fd: libc::c_int) {
    let mark = SELF_MARK;
    // SO_MARK 需要 CAP_NET_ADMIN，守护进程是 root，失败时降级但不影响功能
    unsafe {
        let ret = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &mark as *const u32 as *const libc::c_void,
            std::mem::size_of::<u32>() as libc::socklen_t,
        );
        if ret != 0 {
            debug!("设置 SO_MARK 失败（不影响代理，但可能引起重定向回环）");
        }
    }
}

/// 建立一个带 SO_MARK 标记的 TCP 连接（关闭 Nagle 延迟，减少握手往返耗时）。
async fn connect_marked(addr: SocketAddr) -> io::Result<TcpStream> {
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    set_self_mark(socket.as_raw_fd());
    let stream = socket.connect(addr).await?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// 绑定一个带 SO_MARK 标记的出站 UDP 套接字。
pub fn bind_marked_udp(is_ipv4: bool) -> io::Result<UdpSocket> {
    let bind_addr: SocketAddr = if is_ipv4 {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    };
    let std_sock = std::net::UdpSocket::bind(bind_addr)?;
    std_sock.set_nonblocking(true)?;
    set_self_mark(std_sock.as_raw_fd());
    UdpSocket::from_std(std_sock)
}

/// SOCKS5 握手和认证阶段（TCP CONNECT 与 UDP ASSOCIATE 共用）。
async fn socks5_handshake(stream: &mut TcpStream, proxy: &ProxyTarget) -> Result<()> {
    let methods: &[u8] = if proxy.auth.is_some() {
        &[0x00, 0x02]
    } else {
        &[0x00]
    };
    let mut hello = vec![0x05, methods.len() as u8];
    hello.extend_from_slice(methods);
    stream.write_all(&hello).await.context("SOCKS5 握手失败")?;

    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await.context("SOCKS5 握手失败")?;
    if reply[0] != 0x05 {
        anyhow::bail!("SOCKS5 代理返回了非 5 版本号: {}", reply[0]);
    }

    match reply[1] {
        0x00 => Ok(()),
        0x02 => {
            let auth = proxy
                .auth
                .as_ref()
                .context("SOCKS5 代理要求认证，但配置里没有账号密码")?;
            if auth.username.len() > 255 || auth.password.len() > 255 {
                anyhow::bail!("SOCKS5 账号或密码长度超过 255 字节");
            }
            let mut packet = vec![0x01, auth.username.len() as u8];
            packet.extend_from_slice(auth.username.as_bytes());
            packet.push(auth.password.len() as u8);
            packet.extend_from_slice(auth.password.as_bytes());
            stream.write_all(&packet).await.context("SOCKS5 认证发送失败")?;

            let mut auth_reply = [0u8; 2];
            stream.read_exact(&mut auth_reply).await.context("SOCKS5 认证失败")?;
            if auth_reply[1] != 0x00 {
                anyhow::bail!("SOCKS5 认证被拒绝");
            }
            Ok(())
        }
        0xff => anyhow::bail!("SOCKS5 代理不接受任何认证方式"),
        other => anyhow::bail!("SOCKS5 代理选择了未支持的认证方式: {}", other),
    }
}

/// SOCKS5 握手，支持无认证和用户名密码认证。
async fn socks5_connect(proxy: &ProxyTarget, dest: &Target) -> Result<TcpStream> {
    let mut stream = connect_marked(proxy.addr)
        .await
        .with_context(|| format!("连接 SOCKS5 代理 {} 失败", proxy.addr))?;

    socks5_handshake(&mut stream, proxy).await?;

    // 2. 请求连接目标
    let mut request = vec![0x05, 0x01, 0x00];
    encode_socks5_addr(dest, &mut request)?;
    stream.write_all(&request).await.context("SOCKS5 请求发送失败")?;

    // 3. 读响应（地址长度取决于类型）
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.context("SOCKS5 响应读取失败")?;
    if head[0] != 0x05 {
        anyhow::bail!("SOCKS5 响应版本号错误: {}", head[0]);
    }
    if head[1] != 0x00 {
        anyhow::bail!("SOCKS5 代理拒绝连接，错误码 0x{:02x}", head[1]);
    }

    let _ = read_socks5_addr(&mut stream, head[3]).await?;

    debug!("SOCKS5 隧道建立: {} -> {}", proxy.addr, dest.authority());
    Ok(stream)
}

/// 已建立的 SOCKS5 UDP 关联通道。
///
/// 按 RFC 1928，`control` TCP 连接必须保持存活，一旦关闭代理会立刻回收 UDP 通道。
pub struct Socks5UdpRelay {
    pub control: TcpStream,
    pub socket: UdpSocket,
    pub relay_addr: SocketAddr,
}

/// 向 SOCKS5 代理发起 `UDP ASSOCIATE`（0x03），获取可用于收发 UDP 数据报的通道。
pub async fn open_socks5_udp(proxy: &ProxyTarget) -> Result<Socks5UdpRelay> {
    let mut control = connect_marked(proxy.addr)
        .await
        .with_context(|| format!("连接 SOCKS5 代理 {} 失败", proxy.addr))?;

    socks5_handshake(&mut control, proxy).await?;

    // 请求 UDP ASSOCIATE，客户端地址填全 0（由代理侧按实际来包确定）
    let mut request = vec![0x05, 0x03, 0x00];
    if proxy.addr.is_ipv4() {
        request.push(0x01);
        request.extend_from_slice(&[0u8; 6]);
    } else {
        request.push(0x04);
        request.extend_from_slice(&[0u8; 18]);
    }
    control
        .write_all(&request)
        .await
        .context("SOCKS5 UDP ASSOCIATE 请求发送失败")?;

    let mut head = [0u8; 4];
    control
        .read_exact(&mut head)
        .await
        .context("SOCKS5 UDP ASSOCIATE 响应读取失败")?;
    if head[0] != 0x05 {
        anyhow::bail!("SOCKS5 UDP 响应版本号错误: {}", head[0]);
    }
    if head[1] != 0x00 {
        anyhow::bail!("SOCKS5 代理拒绝 UDP 转发，错误码 0x{:02x}", head[1]);
    }

    let bound = read_socks5_addr(&mut control, head[3]).await?;
    let relay_addr = match bound {
        Target::Ip(addr) => {
            // Clash / mihomo / sing-box 等经常返回 0.0.0.0:port 或 [::]:port，
            // 此时 IP 应回落到代理服务器本身的地址。
            if addr.ip().is_unspecified() {
                SocketAddr::new(proxy.addr.ip(), addr.port())
            } else {
                addr
            }
        }
        Target::Name { host, port } => {
            let resolved = tokio::net::lookup_host((host.as_str(), port))
                .await
                .with_context(|| format!("解析 SOCKS5 UDP 中继域名 {}:{} 失败", host, port))?
                .next()
                .context("SOCKS5 UDP 中继域名未返回任何地址")?;
            resolved
        }
    };

    if relay_addr.port() == 0 {
        anyhow::bail!("SOCKS5 代理返回的 UDP 中继端口为 0");
    }

    let socket = bind_marked_udp(relay_addr.is_ipv4()).context("创建 SOCKS5 UDP 套接字失败")?;
    socket
        .connect(relay_addr)
        .await
        .with_context(|| format!("绑定 SOCKS5 UDP 中继 {} 失败", relay_addr))?;

    debug!("SOCKS5 UDP 关联建立: {} -> relay {}", proxy.addr, relay_addr);
    Ok(Socks5UdpRelay {
        control,
        socket,
        relay_addr,
    })
}

/// 把目标地址和 UDP 载荷封装成 RFC 1928 SOCKS5 UDP 数据报。
pub fn encode_socks5_udp(dest: &Target, payload: &[u8]) -> Result<Vec<u8>> {
    let mut packet = Vec::with_capacity(32 + payload.len());
    // RSV (2) + FRAG (1)
    packet.extend_from_slice(&[0x00, 0x00, 0x00]);
    encode_socks5_addr(dest, &mut packet)?;
    packet.extend_from_slice(payload);
    Ok(packet)
}

/// 解包 RFC 1928 SOCKS5 UDP 数据报，返回 `(来源目标, 载荷切片)`。
pub fn decode_socks5_udp(packet: &[u8]) -> Result<(Target, &[u8])> {
    if packet.len() < 4 {
        anyhow::bail!("SOCKS5 UDP 数据报过短");
    }
    if packet[0] != 0x00 || packet[1] != 0x00 {
        anyhow::bail!("SOCKS5 UDP 保留字节非零");
    }
    if packet[2] != 0x00 {
        anyhow::bail!("不支持分片的 SOCKS5 UDP 数据报（FRAG={}）", packet[2]);
    }
    let atyp = packet[3];
    match atyp {
        0x01 => {
            if packet.len() < 10 {
                anyhow::bail!("SOCKS5 UDP IPv4 头不完整");
            }
            let ip = Ipv4Addr::new(packet[4], packet[5], packet[6], packet[7]);
            let port = u16::from_be_bytes([packet[8], packet[9]]);
            Ok((ip_target(IpAddr::V4(ip), port), &packet[10..]))
        }
        0x04 => {
            if packet.len() < 22 {
                anyhow::bail!("SOCKS5 UDP IPv6 头不完整");
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[4..20]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([packet[20], packet[21]]);
            Ok((ip_target(IpAddr::V6(ip), port), &packet[22..]))
        }
        0x03 => {
            if packet.len() < 5 {
                anyhow::bail!("SOCKS5 UDP 域名长度缺失");
            }
            let len = packet[4] as usize;
            let header_end = 5 + len + 2;
            if packet.len() < header_end {
                anyhow::bail!("SOCKS5 UDP 域名头不完整");
            }
            let host = std::str::from_utf8(&packet[5..5 + len])
                .context("SOCKS5 UDP 域名非合法 UTF-8")?
                .to_string();
            let port = u16::from_be_bytes([packet[5 + len], packet[6 + len]]);
            Ok((Target::Name { host, port }, &packet[header_end..]))
        }
        other => anyhow::bail!("SOCKS5 UDP 未知地址类型: 0x{:02x}", other),
    }
}

fn encode_socks5_addr(dest: &Target, out: &mut Vec<u8>) -> Result<()> {
    match dest {
        Target::Ip(SocketAddr::V4(v4)) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
        }
        Target::Ip(SocketAddr::V6(v6)) => {
            out.push(0x04);
            out.extend_from_slice(&v6.ip().octets());
        }
        Target::Name { host, .. } => {
            if host.len() > 255 {
                anyhow::bail!("域名过长: {}", host);
            }
            out.push(0x03);
            out.push(host.len() as u8);
            out.extend_from_slice(host.as_bytes());
        }
    }
    out.extend_from_slice(&dest.port().to_be_bytes());
    Ok(())
}

async fn read_socks5_addr(stream: &mut TcpStream, atyp: u8) -> Result<Target> {
    match atyp {
        0x01 => {
            let mut buf = [0u8; 6];
            stream.read_exact(&mut buf).await.context("SOCKS5 响应读取失败")?;
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Ok(ip_target(IpAddr::V4(ip), port))
        }
        0x04 => {
            let mut buf = [0u8; 18];
            stream.read_exact(&mut buf).await.context("SOCKS5 响应读取失败")?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[..16]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            Ok(ip_target(IpAddr::V6(ip), port))
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.context("SOCKS5 响应读取失败")?;
            let mut buf = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut buf).await.context("SOCKS5 响应读取失败")?;
            let host = String::from_utf8(buf[..len[0] as usize].to_vec())
                .context("SOCKS5 响应域名非 UTF-8")?;
            let port = u16::from_be_bytes([buf[len[0] as usize], buf[len[0] as usize + 1]]);
            Ok(Target::Name { host, port })
        }
        other => anyhow::bail!("SOCKS5 响应地址类型未知: 0x{:02x}", other),
    }
}

/// HTTP CONNECT 隧道。
async fn http_connect(proxy: &ProxyTarget, dest: &Target) -> Result<TcpStream> {
    let mut stream = connect_marked(proxy.addr)
        .await
        .with_context(|| format!("连接 HTTP 代理 {} 失败", proxy.addr))?;

    let authority = dest.authority();
    let mut request = format!(
        "CONNECT {} HTTP/1.1\r\nHost: {}\r\n",
        authority, authority
    );

    if let Some(auth) = &proxy.auth {
        let encoded = base64_encode(format!("{}:{}", auth.username, auth.password).as_bytes());
        request.push_str(&format!("Proxy-Authorization: Basic {}\r\n", encoded));
    }
    request.push_str("\r\n");

    stream
        .write_all(request.as_bytes())
        .await
        .context("发送 CONNECT 请求失败")?;

    // 读到空行结束的响应头
    let mut response = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte).await {
            Ok(0) => anyhow::bail!("HTTP 代理在响应前关闭了连接"),
            Ok(_) => {
                response.push(byte[0]);
                if response.ends_with(b"\r\n\r\n") {
                    break;
                }
                if response.len() > 8192 {
                    anyhow::bail!("HTTP 代理响应头过长");
                }
            }
            Err(e) => return Err(e).context("读取 HTTP 代理响应失败"),
        }
    }

    let head = String::from_utf8_lossy(&response);
    let status_line = head.lines().next().unwrap_or("");
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok());

    match code {
        Some(200) => {
            debug!("HTTP CONNECT 隧道建立: {} -> {}", proxy.addr, authority);
            Ok(stream)
        }
        other => anyhow::bail!(
            "HTTP 代理拒绝 CONNECT（状态码 {:?}）: {}",
            other,
            status_line
        ),
    }
}

/// 把 IP 地址和端口拼成 `Target`。
pub fn ip_target(ip: IpAddr, port: u16) -> Target {
    match ip {
        IpAddr::V4(v4) => Target::Ip(SocketAddr::V4(std::net::SocketAddrV4::new(v4, port))),
        IpAddr::V6(v6) => Target::Ip(SocketAddr::V6(std::net::SocketAddrV6::new(v6, port, 0, 0))),
    }
}

fn base64_encode(input: &[u8]) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut result = String::new();

    for chunk in input.chunks(3) {
        let b1 = chunk[0];
        let b2 = chunk.get(1).copied().unwrap_or(0);
        let b3 = chunk.get(2).copied().unwrap_or(0);

        result.push(CHARS[(b1 >> 2) as usize] as char);
        result.push(CHARS[(((b1 & 0x03) << 4) | (b2 >> 4)) as usize] as char);

        if chunk.len() > 1 {
            result.push(CHARS[(((b2 & 0x0f) << 2) | (b3 >> 6)) as usize] as char);
        } else {
            result.push('=');
        }

        if chunk.len() > 2 {
            result.push(CHARS[(b3 & 0x3f) as usize] as char);
        } else {
            result.push('=');
        }
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_base64_encode() {
        assert_eq!(base64_encode(b"hello"), "aGVsbG8=");
        assert_eq!(base64_encode(b"user:pass"), "dXNlcjpwYXNz");
    }

    #[test]
    fn test_target_authority() {
        let t = ip_target("1.2.3.4".parse().unwrap(), 443);
        assert_eq!(t.authority(), "1.2.3.4:443");
        assert_eq!(t.host(), "1.2.3.4");

        let t = Target::Name {
            host: "github.com".into(),
            port: 443,
        };
        assert_eq!(t.authority(), "github.com:443");
    }

    #[test]
    fn socks5_udp_编解码_ipv4_ipv6_域名() {
        let cases = vec![
            ip_target("8.8.8.8".parse().unwrap(), 53),
            ip_target("2001:4860:4860::8888".parse().unwrap(), 443),
            Target::Name {
                host: "dns.google".into(),
                port: 53,
            },
        ];

        for target in cases {
            let encoded = encode_socks5_udp(&target, b"hello-udp").unwrap();
            let (decoded, payload) = decode_socks5_udp(&encoded).unwrap();
            assert_eq!(decoded.host(), target.host());
            assert_eq!(decoded.port(), target.port());
            assert_eq!(payload, b"hello-udp");
        }

        // 分片数据包必须拒绝
        let mut frag = encode_socks5_udp(&ip_target("1.1.1.1".parse().unwrap(), 53), b"x").unwrap();
        frag[2] = 1;
        assert!(decode_socks5_udp(&frag).is_err());
    }

    #[tokio::test]
    async fn socks5_udp_associate_零地址回落到代理主机() {
        use tokio::net::TcpListener;

        let tcp_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy_addr = tcp_listener.local_addr().unwrap();
        let udp_relay = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let udp_port = udp_relay.local_addr().unwrap().port();

        tokio::spawn(async move {
            let (mut s, _) = tcp_listener.accept().await.unwrap();
            let mut hello = [0u8; 3];
            s.read_exact(&mut hello).await.unwrap();
            s.write_all(&[0x05, 0x00]).await.unwrap();

            let mut req = [0u8; 10];
            s.read_exact(&mut req).await.unwrap();
            assert_eq!(req[1], 0x03, "应为 UDP ASSOCIATE");

            // 模拟 Clash 返回 0.0.0.0:<udp_port>
            let mut resp = vec![0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0];
            resp.extend_from_slice(&udp_port.to_be_bytes());
            s.write_all(&resp).await.unwrap();

            // 保持控制连接存活直到客户端退出
            let mut buf = [0u8; 1];
            let _ = s.read(&mut buf).await;
        });

        let proxy = ProxyTarget {
            addr: proxy_addr,
            proxy_type: ProxyType::Socks5,
            auth: None,
        };
        let assoc = open_socks5_udp(&proxy).await.unwrap();
        assert_eq!(assoc.relay_addr, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), udp_port));
    }

    /// 联调本机 127.0.0.1:7897 的 SOCKS5 TCP 转发（需本机代理在线）。
    #[tokio::test]
    #[ignore]
    async fn 真实_socks5_代理_tcp_连通() {
        let proxy = ProxyTarget {
            addr: "127.0.0.1:7897".parse().unwrap(),
            proxy_type: ProxyType::Socks5,
            auth: None,
        };
        let dest = Target::Name {
            host: "github.com".into(),
            port: 80,
        };
        let mut stream = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            open_via(&proxy, &dest),
        )
        .await
        .expect("SOCKS5 TCP 连接超时")
        .expect("SOCKS5 TCP 连接失败");

        stream
            .write_all(b"HEAD / HTTP/1.1\r\nHost: github.com\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut buf = [0u8; 256];
        let n = tokio::time::timeout(std::time::Duration::from_secs(10), stream.read(&mut buf))
            .await
            .expect("读取响应超时")
            .expect("读取响应失败");
        let head = String::from_utf8_lossy(&buf[..n]);
        println!("SOCKS5 TCP 响应首行: {}", head.lines().next().unwrap_or(""));
        assert!(head.starts_with("HTTP/1."), "意外的 HTTP 响应: {}", head);
    }
}