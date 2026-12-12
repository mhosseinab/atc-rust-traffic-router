//! Anonymous-network classification is injected so policy can run without a database.

use std::net::IpAddr;

use serde_json::Value;

use super::{Network, PolicyError, parse_networks, read_json};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AnonymousKinds {
    pub anonymous_vpn: bool,
    pub hosting_provider: bool,
    pub public_proxy: bool,
    pub tor_exit_node: bool,
}

pub trait AnonymousProvider: Send + Sync {
    /// A missing record or unavailable provider does not block the client.
    fn lookup(&self, client: IpAddr) -> Option<AnonymousKinds>;
}

#[derive(Debug, PartialEq, Eq)]
pub enum AnonymousDecision<'a> {
    Allowed,
    Blocked { redirect: Option<&'a str> },
}

#[derive(Debug)]
pub(super) struct AnonymousRules {
    blocked: AnonymousKinds,
    v4: Vec<Network>,
    v6: Vec<Network>,
    redirect: Option<String>,
}

impl Default for AnonymousRules {
    fn default() -> Self {
        Self {
            blocked: AnonymousKinds {
                anonymous_vpn: true,
                hosting_provider: true,
                public_proxy: true,
                tor_exit_node: true,
            },
            v4: Vec::new(),
            v6: Vec::new(),
            redirect: None,
        }
    }
}

impl AnonymousRules {
    pub(super) fn parse(bytes: &[u8]) -> Result<Self, PolicyError> {
        let input = read_json(bytes, "anonymous")?;
        let modes = input["anonymousIp"]
            .as_object()
            .ok_or_else(|| PolicyError("anonymousIp must be an object".into()))?;
        let flag = |name| {
            match modes.get(name) {
                Some(Value::Bool(value)) => Some(*value),
                Some(Value::String(value)) if value.trim() == "true" => Some(true),
                Some(Value::String(value)) if value.trim() == "false" => Some(false),
                Some(Value::Number(value)) => value.as_i64().map(|value| value != 0),
                _ => None,
            }
            .ok_or_else(|| PolicyError(format!("anonymousIp.{name} must be a boolean")))
        };
        let blocked = AnonymousKinds {
            anonymous_vpn: flag("blockAnonymousVPN")?,
            hosting_provider: flag("blockHostingProvider")?,
            public_proxy: flag("blockPublicProxy")?,
            tor_exit_node: flag("blockTorExitNode")?,
        };
        let v4 = parse_networks(input.get("ip4Whitelist"), "ip4Whitelist")?;
        let v6 = parse_networks(input.get("ip6Whitelist"), "ip6Whitelist")?;
        if v4.iter().any(|entry| entry.address.is_ipv6())
            || v6.iter().any(|entry| entry.address.is_ipv4())
        {
            return Err(PolicyError(
                "anonymous whitelist entries must match the configured IP family".into(),
            ));
        }
        let redirect = input
            .get("redirectUrl")
            .map(|value| {
                value
                    .as_str()
                    .filter(|url| !url.is_empty() && !url.chars().any(char::is_control))
                    .map(str::to_owned)
                    .ok_or_else(|| {
                        PolicyError("anonymous redirectUrl must be a nonempty URL".into())
                    })
            })
            .transpose()?;
        Ok(Self {
            blocked,
            v4,
            v6,
            redirect,
        })
    }

    pub(super) fn evaluate(
        &self,
        client: IpAddr,
        provider: Option<&dyn AnonymousProvider>,
    ) -> AnonymousDecision<'_> {
        let whitelist = if client.is_ipv4() { &self.v4 } else { &self.v6 };
        if whitelist.iter().any(|network| network.contains(client)) {
            return AnonymousDecision::Allowed;
        }

        let Some(kinds) = provider.and_then(|provider| provider.lookup(client)) else {
            return AnonymousDecision::Allowed;
        };
        if (self.blocked.anonymous_vpn && kinds.anonymous_vpn)
            || (self.blocked.hosting_provider && kinds.hosting_provider)
            || (self.blocked.public_proxy && kinds.public_proxy)
            || (self.blocked.tor_exit_node && kinds.tor_exit_node)
        {
            AnonymousDecision::Blocked {
                redirect: self.redirect.as_deref(),
            }
        } else {
            AnonymousDecision::Allowed
        }
    }
}
