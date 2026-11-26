use anyhow::{Context, Result};
use routetile_core::{ProxyAction, ProxyTarget, ProxyType};
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, error, warn};

/// 代理处理器
pub struct ProxyHandler;

impl ProxyHandler {
    /// 处理一个连接请求
    pub async fn handle_connection(
        action: ProxyAction,
        dest_addr: SocketAddr,
    ) -> Result<TcpStream> {
        match action {
            ProxyAction::Direct => {
                debug!("直连到 {}", dest_addr);
                Self::direct_connect(dest_addr).await
            }
            ProxyAction::Proxy(target) => {
                debug!("通过代理 {} 连接到 {}", target.addr, dest_addr);
                Self::proxy_connect(target, dest_addr).await
            }
            ProxyAction::Reject => {
                warn!("拒绝连接到 {}", dest_addr);
                anyhow::bail!("连接被规则拒绝");
            }
        }
    }

    /// 直接连接
    async fn direct_connect(dest_addr: SocketAddr) -> Result<TcpStream> {
        let stream = TcpStream::connect(dest_addr)
            .await
            .context("直连失败")?;
        debug!("直连建立: {}", dest_addr);
        Ok(stream)
    }

    /// 通过代理连接
    async fn proxy_connect(target: ProxyTarget, dest_addr: SocketAddr) -> Result<TcpStream> {
        match target.proxy_type {
            ProxyType::Socks5 => Self::socks5_connect(target, dest_addr).await,
            ProxyType::Http => Self::http_connect(target, dest_addr).await,
        }
    }

    /// SOCKS5 代理连接
    async fn socks5_connect(target: ProxyTarget, dest_addr: SocketAddr) -> Result<TcpStream> {
        use tokio_socks::tcp::Socks5Stream;

        let stream = if let Some(auth) = target.auth {
            Socks5Stream::connect_with_password(
                target.addr,
                dest_addr,
                &auth.username,
                &auth.password,
            )
            .await
            .context("SOCKS5 代理连接失败")?
        } else {
            Socks5Stream::connect(target.addr, dest_addr)
                .await
                .context("SOCKS5 代理连接失败")?
        };

        debug!("SOCKS5 连接建立: {} -> {}", target.addr, dest_addr);
        Ok(stream.into_inner())
    }

    /// HTTP CONNECT 代理连接
    async fn http_connect(target: ProxyTarget, dest_addr: SocketAddr) -> Result<TcpStream> {
        let mut stream = TcpStream::connect(target.addr)
            .await
            .context("连接到 HTTP 代理失败")?;

        // 发送 CONNECT 请求
        let request = format!(
            "CONNECT {} HTTP/1.1\r\nHost: {}\r\n",
            dest_addr, dest_addr
        );

        // 如果有认证
        let request = if let Some(auth) = &target.auth {
            let credentials = format!("{}:{}", auth.username, auth.password);
            let encoded = base64_encode(credentials.as_bytes());
            format!("{}Proxy-Authorization: Basic {}\r\n\r\n", request, encoded)
        } else {
            format!("{}\r\n", request)
        };

        stream
            .write_all(request.as_bytes())
            .await
            .context("发送 CONNECT 请求失败")?;

        // 读取响应
        let mut response = vec![0u8; 1024];
        let n = stream
            .read(&mut response)
            .await
            .context("读取代理响应失败")?;

        let response_str = String::from_utf8_lossy(&response[..n]);

        // 检查响应状态
        if !response_str.starts_with("HTTP/1.1 200") && !response_str.starts_with("HTTP/1.0 200")
        {
            anyhow::bail!("HTTP 代理返回错误: {}", response_str.lines().next().unwrap_or(""));
        }

        debug!("HTTP CONNECT 建立: {} -> {}", target.addr, dest_addr);
        Ok(stream)
    }
}

/// 简单的 Base64 编码（避免引入额外依赖）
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
}
