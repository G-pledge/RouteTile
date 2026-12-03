use crate::config::{Config, Rule};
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

    /// 检查单条规则是否匹配：
    /// - 同一维度（程序 / 目标地址 / 端口）内多个条件为「任一命中（OR）」
    ///   例如同条规则写多个程序 `brave` + `chrome`，或写多个域名后缀 `google.com` + `googleapis.com`
    /// - 不同维度之间为「同时满足（AND）」
    ///   例如 `程序 = chrome` 且 `目标 = github.com` 且 `端口 = 443`
    fn rule_matches(&self, rule: &Rule, conn: &ConnectionInfo) -> bool {
        if rule.matches.is_empty() {
            return false;
        }

        let mut has_process = false;
        let mut process_ok = false;
        let mut has_target = false;
        let mut target_ok = false;
        let mut has_port = false;
        let mut port_ok = false;

        for pattern in &rule.matches {
            match pattern {
                MatchPattern::Process(_) => {
                    has_process = true;
                    if !process_ok && self.pattern_matches(pattern, conn) {
                        process_ok = true;
                    }
                }
                MatchPattern::Port(_) | MatchPattern::PortRange(_, _) => {
                    has_port = true;
                    if !port_ok && self.pattern_matches(pattern, conn) {
                        port_ok = true;
                    }
                }
                MatchPattern::Domain(_)
                | MatchPattern::DomainSuffix(_)
                | MatchPattern::DomainKeyword(_)
                | MatchPattern::IpCidr(_)
                | MatchPattern::HostGlob(_) => {
                    has_target = true;
                    if !target_ok && self.pattern_matches(pattern, conn) {
                        target_ok = true;
                    }
                }
            }
        }

        (!has_process || process_ok) && (!has_target || target_ok) && (!has_port || port_ok)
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
                // 优先用原始目标 IP（即使 destination 已嗅探成域名也能命中网段规则）
                if let Some(ip) = conn.ip {
                    cidr.contains(&ip)
                } else if let Ok(ip) = conn.destination.parse::<IpAddr>() {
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

/// 进程/命令条件：当前进程名、当前程序路径/文件名，或父进程/祖先命令链（如终端或父命令），任一命中即可。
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

    if let Some(exe) = &conn.exe {
        if match_name_or_path(pattern, exe) {
            return true;
        }
    }

    conn.ancestors
        .iter()
        .any(|ancestor| match_name_or_path(pattern, ancestor))
}

fn match_name_or_path(pattern: &str, value: &str) -> bool {
    if wildcard_match(pattern, value) {
        return true;
    }
    let file_name = value.rsplit('/').next().unwrap_or(value);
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
    use crate::config::RuleAction;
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
            ip: None,
            port: 443,
            pid: 100,
            process: Some("chrome".into()),
            exe: Some("/opt/google/chrome/chrome".into()),
            ancestors: Vec::new(),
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
    fn 程序条件能匹配父命令和终端祖先链() {
        let engine = RuleEngine::new(crate::config::Config {
            proxies: vec![],
            rules: vec![
                Rule {
                    name: Some("按父命令".into()),
                    matches: vec![MatchPattern::Process("git".into())],
                    action: RuleAction::Simple("Direct".into()),
                },
                Rule {
                    name: Some("按终端".into()),
                    matches: vec![MatchPattern::Process("konsole".into())],
                    action: RuleAction::Simple("Direct".into()),
                },
            ],
            default_action: ProxyAction::Reject,
            ..Default::default()
        });

        // git 触发子进程 git-remote-https 发起网络请求，应命中按父命令规则
        let git_child = ConnectionInfo {
            destination: "github.com".into(),
            ip: None,
            port: 443,
            pid: 200,
            process: Some("git-remote-http".into()),
            exe: Some("/usr/lib/git-core/git-remote-https".into()),
            ancestors: vec![
                "/usr/bin/git".into(),
                "/usr/bin/zsh".into(),
                "/usr/bin/konsole".into(),
            ],
            protocol: Protocol::Tcp,
        };
        assert_eq!(
            engine.match_connection(&git_child).rule_name.as_deref(),
            Some("按父命令")
        );

        // 终端里执行 curl，应命中按终端规则
        let terminal_curl = ConnectionInfo {
            destination: "ip.sb".into(),
            ip: None,
            port: 443,
            pid: 201,
            process: Some("curl".into()),
            exe: Some("/usr/bin/curl".into()),
            ancestors: vec!["/usr/bin/zsh".into(), "/usr/bin/konsole".into()],
            protocol: Protocol::Tcp,
        };
        assert_eq!(
            engine.match_connection(&terminal_curl).rule_name.as_deref(),
            Some("按终端")
        );

        // 桌面直接启动的浏览器没有终端祖先，不应误命中
        let desktop_browser = ConnectionInfo {
            destination: "ip.sb".into(),
            ip: None,
            port: 443,
            pid: 202,
            process: Some("chrome".into()),
            exe: Some("/opt/google/chrome/chrome".into()),
            ancestors: Vec::new(),
            protocol: Protocol::Tcp,
        };
        assert!(engine.match_connection(&desktop_browser).rule_name.is_none());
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
            ip: None,
            port: 80,
            pid: 1,
            process: None,
            exe: None,
            ancestors: Vec::new(),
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
            ip: None,
            port: 443,
            pid: 1234,
            process: None,
            exe: None,
            ancestors: Vec::new(),
            protocol: Protocol::Tcp,
        };
        let result = engine.match_connection(&conn1);
        assert!(matches!(result.action, ProxyAction::Direct));

        // 应该匹配（完全匹配）
        let conn2 = ConnectionInfo {
            destination: "example.com".into(),
            ip: None,
            port: 443,
            pid: 1234,
            process: None,
            exe: None,
            ancestors: Vec::new(),
            protocol: Protocol::Tcp,
        };
        let result = engine.match_connection(&conn2);
        assert!(matches!(result.action, ProxyAction::Direct));

        // 不应该匹配（前缀不带点）
        let conn3 = ConnectionInfo {
            destination: "notexample.com".into(),
            ip: None,
            port: 443,
            pid: 1234,
            process: None,
            exe: None,
            ancestors: Vec::new(),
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
            ip: None,
            port: 80,
            pid: 1234,
            process: None,
            exe: None,
            ancestors: Vec::new(),
            protocol: Protocol::Tcp,
        };
        let result = engine.match_connection(&conn1);
        assert!(matches!(result.action, ProxyAction::Direct));

        // 即使 destination 已嗅探为域名，原始 IP 仍能命中网段规则
        let conn_sniffed = ConnectionInfo {
            destination: "router.local".into(),
            ip: Some("192.168.1.1".parse().unwrap()),
            port: 443,
            pid: 1234,
            process: None,
            exe: None,
            ancestors: Vec::new(),
            protocol: Protocol::Tcp,
        };
        assert!(matches!(engine.match_connection(&conn_sniffed).action, ProxyAction::Direct));

        // 不应该匹配
        let conn2 = ConnectionInfo {
            destination: "10.0.0.1".into(),
            ip: None,
            port: 80,
            pid: 1234,
            process: None,
            exe: None,
            ancestors: Vec::new(),
            protocol: Protocol::Tcp,
        };
        let result = engine.match_connection(&conn2);
        assert!(matches!(result.action, ProxyAction::Reject));
    }

    #[test]
    fn 同维度多条件按或匹配_跨维度按且匹配() {
        let engine = RuleEngine::new(crate::config::Config {
            proxies: vec![],
            rules: vec![
                Rule {
                    name: Some("多程序".into()),
                    matches: vec![
                        MatchPattern::Process("brave".into()),
                        MatchPattern::Process("chrome".into()),
                        MatchPattern::DomainSuffix("google.com".into()),
                        MatchPattern::DomainSuffix("googleapis.com".into()),
                        MatchPattern::Port(443),
                    ],
                    action: RuleAction::Simple("Direct".into()),
                },
                Rule {
                    name: Some("多网段".into()),
                    matches: vec![
                        MatchPattern::IpCidr("127.0.0.0/8".parse().unwrap()),
                        MatchPattern::IpCidr("192.168.0.0/16".parse().unwrap()),
                    ],
                    action: RuleAction::Simple("Direct".into()),
                },
            ],
            default_action: ProxyAction::Reject,
            ..Default::default()
        });

        let make = |proc_name: &str, dest: &str, port: u16| ConnectionInfo {
            destination: dest.into(),
            ip: None,
            port,
            pid: 1,
            process: Some(proc_name.into()),
            exe: None,
            ancestors: Vec::new(),
            protocol: Protocol::Tcp,
        };

        // chrome + googleapis.com + 443：三个维度各自任一命中 → 命中「多程序」
        assert_eq!(
            engine.match_connection(&make("chrome", "fonts.googleapis.com", 443)).rule_name.as_deref(),
            Some("多程序")
        );
        // brave + google.com + 443 → 命中「多程序」
        assert_eq!(
            engine.match_connection(&make("brave", "www.google.com", 443)).rule_name.as_deref(),
            Some("多程序")
        );
        // 端口不对（跨维度 AND）→ 不命中
        assert!(engine.match_connection(&make("chrome", "www.google.com", 80)).rule_name.is_none());
        // 程序不对（跨维度 AND）→ 不命中
        assert!(engine.match_connection(&make("firefox", "www.google.com", 443)).rule_name.is_none());
        // 两个网段命中其一 → 命中「多网段」
        assert_eq!(
            engine.match_connection(&make("curl", "192.168.1.10", 80)).rule_name.as_deref(),
            Some("多网段")
        );
    }
}