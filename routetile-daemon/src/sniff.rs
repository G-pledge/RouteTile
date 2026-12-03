//! 从连接开头的字节里嗅探真实域名。
//!
//! 内核钩子只看得到 IP，规则里写的域名永远匹配不上。
//! 所以中继在转发之前先看一眼开头：HTTPS 读 TLS 握手里的 SNI，
//! HTTP 读请求头里的 Host。嗅探用 `peek`，不消费数据。

use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::{timeout_at, Instant};
use tracing::debug;

/// 嗅探结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sniffed {
    /// 拿到域名了
    Host(String),
    /// 字节不够或不是能识别的协议，按 IP 处理
    Unknown,
}

/// 只有这些端口才值得嗅探，别的协议看不懂就别浪费时间。
pub fn worth_sniffing(port: u16) -> bool {
    matches!(port, 80 | 443 | 8080 | 8443)
}

/// 在连接开头嗅探域名，最多等 `budget`。
pub async fn sniff_host(stream: &TcpStream, port: u16, budget: Duration) -> Sniffed {
    if !worth_sniffing(port) {
        return Sniffed::Unknown;
    }

    let deadline = Instant::now() + budget;
    let mut buf = vec![0u8; 8192];

    loop {
        let read = match timeout_at(deadline, stream.peek(&mut buf)).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => {
                debug!("嗅探读取失败: {:?}", e);
                return Sniffed::Unknown;
            }
            Err(_) => return Sniffed::Unknown,
        };

        if read == 0 {
            return Sniffed::Unknown;
        }

        let data = &buf[..read];
        let parsed = if matches!(port, 443 | 8443) {
            parse_tls_sni(data)
        } else {
            parse_http_host(data)
        };

        match parsed {
            Parse::Found(host) => return Sniffed::Host(host),
            Parse::NeedMore => {
                if read == buf.len() {
                    // 已经读满还解析不出来，放弃
                    return Sniffed::Unknown;
                }
                // 继续等后续字节
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            Parse::NotApplicable => return Sniffed::Unknown,
        }
    }
}

enum Parse {
    Found(String),
    NeedMore,
    NotApplicable,
}

/// 解析 TLS ClientHello 里的 SNI 扩展。
fn parse_tls_sni(data: &[u8]) -> Parse {
    // 记录层头：1 字节类型 + 2 字节版本 + 2 字节长度
    if data.len() < 5 {
        return Parse::NeedMore;
    }
    if data[0] != 0x16 {
        return Parse::NotApplicable; // 不是 TLS 握手
    }
    let record_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    if data.len() < 5 + record_len {
        // 握手指明了长度但还没收全，先等
        if record_len > 16 * 1024 {
            return Parse::NotApplicable;
        }
        // 头部信息可能已经够了，先尽量往下解析
    }

    let hs = &data[5..];
    if hs.len() < 4 {
        return Parse::NeedMore;
    }
    if hs[0] != 0x01 {
        return Parse::NotApplicable; // 不是 ClientHello
    }
    let hs_len = u32::from_be_bytes([0, hs[1], hs[2], hs[3]]) as usize;

    // 跳过版本(2) + random(32)
    let mut pos = 4 + 34;
    if hs.len() < pos {
        return Parse::NeedMore;
    }

    // session_id
    let sid_len = hs[pos] as usize;
    pos += 1 + sid_len;
    if hs.len() < pos + 2 {
        return Parse::NeedMore;
    }

    // cipher_suites
    let cs_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if hs.len() < pos + 1 {
        return Parse::NeedMore;
    }

    // compression_methods
    let comp_len = hs[pos] as usize;
    pos += 1 + comp_len;
    if hs.len() < pos + 2 {
        return Parse::NeedMore;
    }

    // extensions
    let ext_total = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2;
    let ext_end = pos + ext_total;

    while pos + 4 <= hs.len() && pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let ext_len = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;

        if pos + ext_len > hs.len() {
            return Parse::NeedMore;
        }

        if ext_type == 0x0000 {
            // server_name
            let ext = &hs[pos..pos + ext_len];
            if ext.len() < 5 {
                return Parse::NeedMore;
            }
            // 列表长度(2) + 类型(1) + 名称长度(2)
            let name_len = u16::from_be_bytes([ext[3], ext[4]]) as usize;
            if ext.len() < 5 + name_len {
                return Parse::NeedMore;
            }
            if ext[2] != 0x00 {
                return Parse::NotApplicable;
            }
            let name = String::from_utf8_lossy(&ext[5..5 + name_len]).to_string();
            return if name.is_empty() {
                Parse::NotApplicable
            } else {
                Parse::Found(name)
            };
        }

        pos += ext_len;
    }

    let _ = hs_len;
    if data.len() < 5 + record_len {
        Parse::NeedMore
    } else {
        Parse::NotApplicable // 握手完整但没有 SNI
    }
}

/// 解析 HTTP 请求头里的 Host。
fn parse_http_host(data: &[u8]) -> Parse {
    let text = String::from_utf8_lossy(data);

    // 请求行必须像 HTTP 方法开头
    let first = text.split("\r\n").next().unwrap_or("");
    if !(first.starts_with("GET ")
        || first.starts_with("POST ")
        || first.starts_with("HEAD ")
        || first.starts_with("PUT ")
        || first.starts_with("OPTIONS ")
        || first.starts_with("DELETE ")
        || first.starts_with("PATCH ")
        || first.starts_with("CONNECT "))
    {
        if data.len() < 16 {
            return Parse::NeedMore;
        }
        return Parse::NotApplicable;
    }

    if !text.contains("\r\n\r\n") {
        if data.len() < 8192 {
            return Parse::NeedMore;
        }
        return Parse::NotApplicable;
    }

    for line in text.split("\r\n") {
        let lower = line.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("host:") {
            // 取出原始大小写的那一段
            let original = &line[line.len() - rest.len()..];
            let host = original.trim();
            let host = match host.rsplit_once(':') {
                Some((h, port)) if port.chars().all(|c| c.is_ascii_digit()) => h,
                _ => host,
            };
            return if host.is_empty() {
                Parse::NotApplicable
            } else {
                Parse::Found(host.to_string())
            };
        }
    }

    Parse::NotApplicable
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 构造一个只有 SNI 扩展的最小 ClientHello。
    fn client_hello(sni: &str) -> Vec<u8> {
        let name = sni.as_bytes();
        let mut ext = Vec::new();
        // server_name 列表长度
        ext.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        ext.push(0x00); // host_name
        ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
        ext.extend_from_slice(name);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // client_version
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session_id 长度
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites 长度
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1); // compression 长度
        body.push(0);
        body.extend_from_slice(&((ext.len() + 4) as u16).to_be_bytes()); // extensions 总长
        body.extend_from_slice(&0u16.to_be_bytes()); // ext type: server_name
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let mut hs = vec![0x01];
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&body);

        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);
        record
    }

    #[test]
    fn 解析_tls_sni() {
        let data = client_hello("github.com");
        match parse_tls_sni(&data) {
            Parse::Found(host) => assert_eq!(host, "github.com"),
            _ => panic!("没解析出 SNI"),
        }
    }

    #[test]
    fn 数据不全时要求更多() {
        let data = client_hello("example.com");
        assert!(matches!(parse_tls_sni(&data[..20]), Parse::NeedMore));
    }

    #[test]
    fn 非_tls_返回不适用() {
        assert!(matches!(parse_tls_sni(b"GET / HTTP/1.1\r\n"), Parse::NotApplicable));
    }

    #[test]
    fn 解析_http_host() {
        let req = b"GET /x HTTP/1.1\r\nHost: api.github.com:443\r\nUser-Agent: t\r\n\r\n";
        match parse_http_host(req) {
            Parse::Found(h) => assert_eq!(h, "api.github.com"),
            _ => panic!("没解析出 Host"),
        }
    }

    #[test]
    fn http_头不全时要求更多() {
        let req = b"GET /x HTTP/1.1\r\nHost: a.com\r\n";
        assert!(matches!(parse_http_host(req), Parse::NeedMore));
    }
}