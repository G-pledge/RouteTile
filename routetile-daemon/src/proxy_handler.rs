//! 用户态代理客户端：直连、SOCKS5、HTTP CONNECT。
//!
//! 自己写而不是用现成库，是因为需要在 socket 上打 SO_MARK 标记，
//! 否则中继自己发出的连接会被防火墙规则再引回自己，直接绕成死循环。

use anyhow::{Context, Result};
use routetile_core::{ProxyTarget, ProxyType};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsRawFd;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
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

/// 建立一个带 SO_MARK 标记的 TCP 连接。
async fn connect_marked(addr: SocketAddr) -> io::Result<TcpStream> {
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };

    let mark = SELF_MARK;
    // SO_MARK 需要 CAP_NET_ADMIN，守护进程是 root，失败时降级但不影响功能
    unsafe {
        let ret = libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &mark as *const u32 as *const libc::c_void,
            std::mem::size_of::<u32>() as libc::socklen_t,
        );
        if ret != 0 {
            debug!("设置 SO_MARK 失败（不影响代理，但可能引起重定向回环）");
        }
    }

    socket.connect(addr).await
}

/// SOCKS5 握手，支持无认证和用户名密码认证。
async fn socks5_connect(proxy: &ProxyTarget, dest: &Target) -> Result<TcpStream> {
    let mut stream = connect_marked(proxy.addr)
        .await
        .with_context(|| format!("连接 SOCKS5 代理 {} 失败", proxy.addr))?;

    // 1. 协商认证方式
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
        0x00 => {}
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
        }
        0xff => anyhow::bail!("SOCKS5 代理不接受任何认证方式"),
        other => anyhow::bail!("SOCKS5 代理选择了未支持的认证方式: {}", other),
    }

    // 2. 请求连接目标
    let mut request = vec![0x05, 0x01, 0x00];
    match dest {
        Target::Ip(SocketAddr::V4(v4)) => {
            request.push(0x01);
            request.extend_from_slice(&v4.ip().octets());
        }
        Target::Ip(SocketAddr::V6(v6)) => {
            request.push(0x04);
            request.extend_from_slice(&v6.ip().octets());
        }
        Target::Name { host, .. } => {
            if host.len() > 255 {
                anyhow::bail!("域名过长: {}", host);
            }
            request.push(0x03);
            request.push(host.len() as u8);
            request.extend_from_slice(host.as_bytes());
        }
    }
    request.extend_from_slice(&dest.port().to_be_bytes());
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

    let skip = match head[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.context("SOCKS5 响应读取失败")?;
            len[0] as usize + 2
        }
        other => anyhow::bail!("SOCKS5 响应地址类型未知: 0x{:02x}", other),
    };
    let mut discard = vec![0u8; skip];
    stream.read_exact(&mut discard).await.context("SOCKS5 响应读取失败")?;

    debug!("SOCKS5 隧道建立: {} -> {}", proxy.addr, dest.authority());
    Ok(stream)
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
}