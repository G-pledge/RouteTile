use crate::config::{Config, Rule, RuleAction};
use crate::types::{ConnectionInfo, MatchPattern, ProxyAction};
use std::net::IpAddr;
use tracing::debug;

/// 规则匹配结果
#[derive(Debug, Clone)]
pub struct RuleMatch {
    /// 匹配到的规则名称
    pub rule_name: Option<String>,
    /// 对应的动作
    pub action: ProxyAction,
}

/// 规则引擎
#[derive(Clone)]
pub struct RuleEngine {
    config: Config,
}

impl RuleEngine {
    pub fn new(config: Config) -> Self {
        Self { config }
    }

    /// 配置里是否有需要域名的规则。
    ///
    /// 没有就不必嗅探 TLS SNI / HTTP Host，省掉那点延迟。
    pub fn uses_domain_rules(&self) -> bool {
        self.config.rules.iter().any(|rule| {
            rule.matches.iter().any(|pattern| {
                matches!(
                    pattern,
                    MatchPattern::Domain(_)
                        | MatchPattern::DomainSuffix(_)
                        | MatchPattern::DomainKeyword(_)
                )
            })
        })
    }

    /// 配置里是否有进程/程序规则。没有就不必去查连接的归属进程。
    pub fn uses_process_rules(&self) -> bool {
        self.config.rules.iter().any(|rule| {
            rule.matches
                .iter()
                .any(|pattern| matches!(pattern, MatchPattern::Process(_)))
        })
    }

    /// 匹配连接信息，返回应该执行的动作
    pub fn match_connection(&self, conn: &ConnectionInfo) -> RuleMatch {
        // 按顺序遍历规则
        for rule in &self.config.rules {
            if self.rule_matches(rule, conn) {
                debug!(
                    rule_name = ?rule.name,
                    dest = %conn.destination,
                    port = conn.port,
                    "规则匹配"
                );
                return RuleMatch {
                    rule_name: rule.name.clone(),
                    action: self.config.resolve_action(&rule.action),
                };
            }
        }

        // 没有规则匹配，使用默认动作
        debug!(
            dest = %conn.destination,
            port = conn.port,
            "无匹配规则，使用默认动作"
        );
        RuleMatch {
            rule_name: None,
            action: self.config.default_action.clone(),
        }
    }

    /// 检查单条规则是否匹配
    fn rule_matches(&self, rule: &Rule, conn: &ConnectionInfo) -> bool {
        // 所有 matches 都要满足（AND 关系）
        rule.matches.iter().all(|pattern| self.pattern_matches(pattern, conn))
    }

    /// 检查单个模式是否匹配
    fn pattern_matches(&self, pattern: &MatchPattern, conn: &ConnectionInfo) -> bool {
        match pattern {
            MatchPattern::Domain(domain) => {
                conn.destination.eq_ignore_ascii_case(domain)
            }
            MatchPattern::DomainSuffix(suffix) => {
                let dest_lower = conn.destination.to_lowercase();
                let suffix_lower = suffix.to_lowercase();
                // 完全匹配或作为子域名
                dest_lower == suffix_lower || dest_lower.ends_with(&format!(".{}", suffix_lower))
            }
            MatchPattern::DomainKeyword(keyword) => {
                conn.destination.to_lowercase().contains(&keyword.to_lowercase())
            }
            MatchPattern::IpCidr(cidr) => {
                // 尝试把 destination 解析为 IP
                if let Ok(ip) = conn.destination.parse::<IpAddr>() {
                    cidr.contains(&ip)
                } else {
                    false
                }
            }
            MatchPattern::Port(port) => conn.port == *port,
            MatchPattern::PortRange(start, end) => {
                conn.port >= *start && conn.port <= *end
            }
            MatchPattern::Process(pattern) => process_matches(pattern, conn),
            MatchPattern::HostGlob(pattern) => wildcard_match(pattern, &conn.destination),
        }
    }
}

/// 进程条件：进程名、程序文件名、程序全路径，任一命中即可。
fn process_matches(pattern: &str, conn: &ConnectionInfo) -> bool {
    let pattern = pattern.trim();
    if pattern.is_empty() {
        return false;
    }

    if let Some(process) = &conn.process {
        if wildcard_match(pattern, process) {
            return true;
        }
    }

    let Some(exe) = &conn.exe else {
        return false;
    };

    // 全路径
    if wildcard_match(pattern, exe) {
        return true;
    }

    // 只写文件名的情况（更常见）：chrome 应该命中 /usr/lib/chrome/chrome
    let file_name = exe.rsplit('/').next().unwrap_or(exe);
    wildcard_match(pattern, file_name)
}

/// 通配符匹配：`*` 任意多个字符，`?` 单个字符。大小写不敏感。
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.to_lowercase().chars().collect();
    let text: Vec<char> = text.to_lowercase().chars().collect();

    // 经典回溯法：记录上一个 * 的位置
    let (mut p, mut t) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut mark = 0usize;

    while t < text.len() {
        if p < pattern.len() && (pattern[p] == '?' || pattern[p] == text[t]) {
            p += 1;
            t += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some(p);
            mark = t;
            p += 1;
        } else if let Some(star_pos) = star {
            p = star_pos + 1;
            mark += 1;
            t = mark;
        } else {
            return false;
        }
    }

    while p < pattern.len() && pattern[p] == '*' {
        p += 1;
    }

    p == pattern.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Protocol;

    #[test]
    fn 程序条件能认进程名和程序路径() {
        let engine = RuleEngine::new(crate::config::Config {
            proxies: vec![],
            rules: vec![Rule {
                name: Some("按程序".into()),
                matches: vec![MatchPattern::Process("chrome".into())],
                action: RuleAction::Simple("Reject".into()),
            }],
            ..Default::default()
        });

        let mut conn = ConnectionInfo {
            destination: "example.com".into(),
            port: 443,
            pid: 100,
            process: Some("chrome".into()),
            exe: Some("/opt/google/chrome/chrome".into()),
            protocol: Protocol::Tcp,
        };
        assert!(engine.match_connection(&conn).rule_name.is_some());

        // 只写文件名也要能命中（common case）
        conn.process = Some("other".into());
        assert!(engine.match_connection(&conn).rule_name.is_some());

        // 换一个程序就不该命中
        conn.process = Some("firefox".into());
        conn.exe = Some("/usr/lib/firefox/firefox".into());
        assert!(engine.match_connection(&conn).rule_name.is_none());

        // 进程信息拿不到时，程序条件一律不命中
        conn.process = None;
        conn.exe = None;
        assert!(engine.match_connection(&conn).rule_name.is_none());
    }

    #[test]
    fn 通配符匹配() {
        assert!(wildcard_match("*.example.com", "a.example.com"));
        assert!(wildcard_match("*example*", "www.Example.com"));
        assert!(wildcard_match("192.168.*", "192.168.1.7"));
        assert!(wildcard_match("chrome", "Chrome"));
        assert!(wildcard_match("ch?ome", "chrome"));
        assert!(!wildcard_match("chrome", "chromium-x"));
        assert!(!wildcard_match("*.cn", "example.com"));
    }

    #[test]
    fn 主机通配条件() {
        let engine = RuleEngine::new(crate::config::Config {
            proxies: vec![],
            rules: vec![Rule {
                name: Some("内网".into()),
                matches: vec![MatchPattern::HostGlob("192.168.*".into())],
                action: RuleAction::Simple("Direct".into()),
            }],
            ..Default::default()
        });

        let conn = ConnectionInfo {
            destination: "192.168.1.20".into(),
            port: 80,
            pid: 1,
            process: None,
            exe: None,
            protocol: Protocol::Tcp,
        };
        assert!(engine.match_connection(&conn).rule_name.is_some());
    }

    #[test]
    fn test_domain_suffix_match() {
        let config = crate::config::Config {
            proxies: vec![],
            rules: vec![Rule {
                name: Some("test".into()),
                matches: vec![MatchPattern::DomainSuffix("example.com".into())],
                action: RuleAction::Simple("Direct".into()),
            }],
            default_action: ProxyAction::Reject,
            intercept: Default::default(),
            socket_path: "".into(),
            log_level: "info".into(),
        };

        let engine = RuleEngine::new(config);

        // 应该匹配
        let conn1 = ConnectionInfo {
            destination: "www.example.com".into(),
            port: 443,
            pid: 1234,
            process: None,
            exe: None,
            protocol: Protocol::Tcp,
        };
        let result = engine.match_connection(&conn1);
        assert!(matches!(result.action, ProxyAction::Direct));

        // 应该匹配（完全匹配）
        let conn2 = ConnectionInfo {
            destination: "example.com".into(),
            port: 443,
            pid: 1234,
            process: None,
            exe: None,
            protocol: Protocol::Tcp,
        };
        let result = engine.match_connection(&conn2);
        assert!(matches!(result.action, ProxyAction::Direct));

        // 不应该匹配（前缀不带点）
        let conn3 = ConnectionInfo {
            destination: "notexample.com".into(),
            port: 443,
            pid: 1234,
            process: None,
            exe: None,
            protocol: Protocol::Tcp,
        };
        let result = engine.match_connection(&conn3);
        assert!(matches!(result.action, ProxyAction::Reject));
    }

    #[test]
    fn test_ip_cidr_match() {
        let config = crate::config::Config {
            proxies: vec![],
            rules: vec![Rule {
                name: Some("test".into()),
                matches: vec![MatchPattern::IpCidr("192.168.0.0/16".parse().unwrap())],
                action: RuleAction::Simple("Direct".into()),
            }],
            default_action: ProxyAction::Reject,
            intercept: Default::default(),
            socket_path: "".into(),
            log_level: "info".into(),
        };

        let engine = RuleEngine::new(config);

        // 应该匹配
        let conn1 = ConnectionInfo {
            destination: "192.168.1.1".into(),
            port: 80,
            pid: 1234,
            process: None,
            exe: None,
            protocol: Protocol::Tcp,
        };
        let result = engine.match_connection(&conn1);
        assert!(matches!(result.action, ProxyAction::Direct));

        // 不应该匹配
        let conn2 = ConnectionInfo {
            destination: "10.0.0.1".into(),
            port: 80,
            pid: 1234,
            process: None,
            exe: None,
            protocol: Protocol::Tcp,
        };
        let result = engine.match_connection(&conn2);
        assert!(matches!(result.action, ProxyAction::Reject));
    }
}