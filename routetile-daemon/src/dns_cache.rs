//! 轻量 DNS 缓存与报文解析：
//! - 从经过中继的 DNS 查询（UDP 53）中识别目标域名
//! - 从 DNS 响应的 A / AAAA 记录里记下 `IP -> 域名`，让后续的 QUIC / UDP
//!   以及非 TLS/HTTP 的 TCP 连接也能命中域名规则。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

const MAX_ENTRIES: usize = 4096;
const MIN_TTL_SECS: u64 = 60;
const MAX_TTL_SECS: u64 = 3600;
const MAX_POINTER_JUMPS: usize = 16;

#[derive(Debug, Default)]
pub struct DnsCache {
    entries: RwLock<HashMap<IpAddr, (String, Instant)>>,
}

impl DnsCache {
    pub fn shared() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// 查这个 IP 最近是否由某个域名解析而来。
    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        let now = Instant::now();
        let guard = self.entries.read().ok()?;
        let (domain, expires_at) = guard.get(&ip)?;
        if *expires_at > now {
            Some(domain.clone())
        } else {
            None
        }
    }

    /// 手动写入一条映射（测试或解析结果写入）。
    pub fn insert(&self, ip: IpAddr, domain: String, ttl_secs: u64) {
        if ip.is_loopback() || ip.is_unspecified() || domain.is_empty() {
            return;
        }
        let ttl = Duration::from_secs(ttl_secs.clamp(MIN_TTL_SECS, MAX_TTL_SECS));
        let expires_at = Instant::now() + ttl;
        let Ok(mut guard) = self.entries.write() else {
            return;
        };
        if guard.len() >= MAX_ENTRIES && !guard.contains_key(&ip) {
            let now = Instant::now();
            guard.retain(|_, (_, exp)| *exp > now);
            if guard.len() >= MAX_ENTRIES {
                if let Some(oldest) = guard
                    .iter()
                    .min_by_key(|(_, (_, exp))| *exp)
                    .map(|(k, _)| *k)
                {
                    guard.remove(&oldest);
                }
            }
        }
        guard.insert(ip, (domain, expires_at));
    }

    /// 解析 DNS 响应报文，将其中 A / AAAA 记录写入缓存。
    pub fn record_from_response(&self, packet: &[u8]) {
        let Some((domain, answers)) = parse_response_records(packet) else {
            return;
        };
        for (ip, ttl) in answers {
            self.insert(ip, domain.clone(), u64::from(ttl));
        }
    }
}

/// 从 DNS 查询报文中提取第一个查询域名（小写、无末尾点）。
pub fn parse_query_name(packet: &[u8]) -> Option<String> {
    if packet.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    // QR 位为 0 表示查询
    if (flags & 0x8000) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return None;
    }
    let (name, next) = read_dns_name(packet, 12)?;
    // Question 末尾必须还有 QTYPE (2) + QCLASS (2)
    if next + 4 > packet.len() || name.is_empty() {
        return None;
    }
    Some(name)
}

/// 从 DNS 响应报文中提取查询域名及所有 A / AAAA 回答记录 `(IP, TTL)`。
pub fn parse_response_records(packet: &[u8]) -> Option<(String, Vec<(IpAddr, u32)>)> {
    if packet.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    // QR 位为 1 表示响应；低 4 位 RCODE 为 0 表示成功
    if (flags & 0x8000) == 0 || (flags & 0x000f) != 0 {
        return None;
    }

    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    if qdcount == 0 || ancount == 0 {
        return None;
    }

    let mut offset = 12;
    let mut query_domain = None;

    for idx in 0..qdcount {
        let (name, next) = read_dns_name(packet, offset)?;
        if next + 4 > packet.len() {
            return None;
        }
        if idx == 0 && !name.is_empty() {
            query_domain = Some(name);
        }
        offset = next + 4;
    }

    let domain = query_domain?;
    let mut results = Vec::new();

    for _ in 0..ancount {
        let (_, next) = read_dns_name(packet, offset)?;
        if next + 10 > packet.len() {
            break;
        }
        let rtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
        let rclass = u16::from_be_bytes([packet[next + 2], packet[next + 3]]);
        let ttl = u32::from_be_bytes([
            packet[next + 4],
            packet[next + 5],
            packet[next + 6],
            packet[next + 7],
        ]);
        let rdlength = u16::from_be_bytes([packet[next + 8], packet[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start.checked_add(rdlength)?;
        if rdata_end > packet.len() {
            break;
        }

        // CLASS IN (1)
        if rclass == 1 {
            match (rtype, rdlength) {
                // A 记录
                (1, 4) => {
                    let ip = IpAddr::V4(Ipv4Addr::new(
                        packet[rdata_start],
                        packet[rdata_start + 1],
                        packet[rdata_start + 2],
                        packet[rdata_start + 3],
                    ));
                    results.push((ip, ttl));
                }
                // AAAA 记录
                (28, 16) => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&packet[rdata_start..rdata_end]);
                    results.push((IpAddr::V6(Ipv6Addr::from(octets)), ttl));
                }
                _ => {}
            }
        }

        offset = rdata_end;
    }

    if results.is_empty() {
        None
    } else {
        Some((domain, results))
    }
}

/// 解析 RFC 1035 域名（支持压缩指针，带跳转次数上限防死循环）。
fn read_dns_name(packet: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;
    let mut jumped = false;
    let mut next_offset = start;
    let mut jumps = 0;

    loop {
        if pos >= packet.len() {
            return None;
        }
        let len = packet[pos];
        if len == 0 {
            if !jumped {
                next_offset = pos + 1;
            }
            break;
        }
        if (len & 0xc0) == 0xc0 {
            if pos + 1 >= packet.len() {
                return None;
            }
            jumps += 1;
            if jumps > MAX_POINTER_JUMPS {
                return None;
            }
            let ptr = (((len & 0x3f) as usize) << 8) | (packet[pos + 1] as usize);
            if ptr >= packet.len() {
                return None;
            }
            if !jumped {
                next_offset = pos + 2;
                jumped = true;
            }
            pos = ptr;
            continue;
        }
        if (len & 0xc0) != 0 {
            return None;
        }
        let label_len = len as usize;
        let label_start = pos + 1;
        let label_end = label_start.checked_add(label_len)?;
        if label_end > packet.len() {
            return None;
        }
        let label = std::str::from_utf8(&packet[label_start..label_end]).ok()?;
        labels.push(label.to_ascii_lowercase());
        pos = label_end;
        if !jumped {
            next_offset = pos;
        }
    }

    Some((labels.join("."), next_offset))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dns_query(domain: &str) -> Vec<u8> {
        let mut p = vec![
            0x12, 0x34, // ID
            0x01, 0x00, // Standard query
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x00, // ANCOUNT=0
            0x00, 0x00, // NSCOUNT=0
            0x00, 0x00, // ARCOUNT=0
        ];
        for label in domain.split('.') {
            p.push(label.len() as u8);
            p.extend_from_slice(label.as_bytes());
        }
        p.push(0x00);
        p.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
        p
    }

    fn dns_response_a(domain: &str, ip: [u8; 4], ttl: u32) -> Vec<u8> {
        let mut p = dns_query(domain);
        p[2] = 0x81; // QR=1
        p[3] = 0x80; // RA=1, RCODE=0
        p[7] = 0x01; // ANCOUNT=1
        // 压缩指针指向 offset 12
        p.extend_from_slice(&[0xc0, 0x0c]);
        p.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // A, IN
        p.extend_from_slice(&ttl.to_be_bytes());
        p.extend_from_slice(&[0x00, 0x04]);
        p.extend_from_slice(&ip);
        p
    }

    #[test]
    fn 解析_dns_查询与_a_响应并缓存() {
        let q = dns_query("API.GitHub.COM");
        assert_eq!(parse_query_name(&q).as_deref(), Some("api.github.com"));

        let r = dns_response_a("API.GitHub.COM", [140, 82, 121, 6], 300);
        assert_eq!(parse_query_name(&r), None);

        let cache = DnsCache::shared();
        cache.record_from_response(&r);
        assert_eq!(
            cache.lookup(IpAddr::V4(Ipv4Addr::new(140, 82, 121, 6))).as_deref(),
            Some("api.github.com")
        );
    }

    #[test]
    fn 恶意指针循环不会死循环() {
        let mut bad = dns_query("a.test");
        // 把域名第一个字节改成指向自己的压缩指针
        bad[12] = 0xc0;
        bad[13] = 0x0c;
        assert_eq!(parse_query_name(&bad), None);
    }
}
