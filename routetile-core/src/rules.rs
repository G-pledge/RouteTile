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
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Protocol;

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
            socket_path: "".into(),
            log_level: "info".into(),
        };

        let engine = RuleEngine::new(config);

        // 应该匹配
        let conn1 = ConnectionInfo {
            destination: "www.example.com".into(),
            port: 443,
            pid: 1234,
            protocol: Protocol::Tcp,
        };
        let result = engine.match_connection(&conn1);
        assert!(matches!(result.action, ProxyAction::Direct));

        // 应该匹配（完全匹配）
        let conn2 = ConnectionInfo {
            destination: "example.com".into(),
            port: 443,
            pid: 1234,
            protocol: Protocol::Tcp,
        };
        let result = engine.match_connection(&conn2);
        assert!(matches!(result.action, ProxyAction::Direct));

        // 不应该匹配（前缀不带点）
        let conn3 = ConnectionInfo {
            destination: "notexample.com".into(),
            port: 443,
            pid: 1234,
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
            socket_path: "".into(),
            log_level: "info".into(),
        };

        let engine = RuleEngine::new(config);

        // 应该匹配
        let conn1 = ConnectionInfo {
            destination: "192.168.1.1".into(),
            port: 80,
            pid: 1234,
            protocol: Protocol::Tcp,
        };
        let result = engine.match_connection(&conn1);
        assert!(matches!(result.action, ProxyAction::Direct));

        // 不应该匹配
        let conn2 = ConnectionInfo {
            destination: "10.0.0.1".into(),
            port: 80,
            pid: 1234,
            protocol: Protocol::Tcp,
        };
        let result = engine.match_connection(&conn2);
        assert!(matches!(result.action, ProxyAction::Reject));
    }
}