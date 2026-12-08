//! Canonical policy decisions shared by DNS and direct-IP admission.

use std::{collections::{BTreeMap, BTreeSet}, net::IpAddr, sync::Arc};
use pw_errs::{Error, Result};
use pw_pathways::{EgressMode, EgressPolicy};

pub const MAX_DNS_ENTRIES: usize = 1024;

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum CanonicalHost {
    Ip(IpAddr),
    Name(Arc<str>),
}

impl CanonicalHost {
    pub fn parse(input: &str) -> Result<Self> {
        if input.is_empty() || input.len() > 253 || input.trim() != input {
            return Err(Error::bad_parameter("invalid destination host"));
        }
        if let Ok(ip) = input.parse::<IpAddr>() {
            return Ok(Self::Ip(ip.to_canonical()));
        }
        let name = input.strip_suffix('.').unwrap_or(input);
        match url::Host::parse(name).map_err(Error::bad_parameter)? {
            url::Host::Domain(domain) if domain.len() <= 253
                && domain.split('.').all(|label| !label.is_empty() && label.len() <= 63
                    && !label.starts_with('-') && !label.ends_with('-')
                    && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')) =>
                Ok(Self::Name(Arc::from(domain))),
            // URL parsing accepts integer/octal/shortened IP spellings. The explicit IpAddr
            // parse above is the only numeric form admitted; never compare those as domains.
            _ => Err(Error::bad_parameter("non-canonical destination host")),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EgressDecision {
    InternalApp(Arc<str>),
    ForwardExternal,
    Drop,
}

/// Immutable, bounded policy. Normalize once at installation, not once per packet or rule.
#[derive(Clone)]
pub struct DestinationPolicy {
    mode: EgressMode,
    names: BTreeSet<Arc<str>>,
    addresses: BTreeSet<IpAddr>,
    networks: Vec<ipnet::IpNet>,
    internal_apps: BTreeMap<Arc<str>, Arc<str>>,
    app_identities: BTreeSet<Arc<str>>,
}

impl DestinationPolicy {
    pub fn compile(policy: &EgressPolicy, internal_apps: &BTreeMap<String, String>) -> Result<Self> {
        if policy.allowed.len() > MAX_DNS_ENTRIES || internal_apps.len() > MAX_DNS_ENTRIES {
            return Err(Error::bad_parameter("egress policy exceeds destination capacity"));
        }
        let mut names = BTreeSet::new();
        let mut addresses = BTreeSet::new();
        let mut networks = Vec::new();
        for entry in &policy.allowed {
            if entry.len() > 253 {
                return Err(Error::bad_parameter("egress destination exceeds name bound"));
            }
            if entry.contains('/') {
                let network: ipnet::IpNet = entry.parse().map_err(Error::bad_parameter)?;
                if network.addr().to_canonical() != network.addr() {
                    return Err(Error::bad_parameter("use an IPv4 CIDR for mapped IPv4 addresses"));
                }
                networks.push(network.trunc());
            } else {
                match CanonicalHost::parse(entry)? {
                    CanonicalHost::Name(name) => { names.insert(name); }
                    CanonicalHost::Ip(address) => { addresses.insert(address); }
                }
            }
        }
        let mut apps = BTreeMap::new();
        let mut app_identities = BTreeSet::new();
        for (hostname, app) in internal_apps {
            let CanonicalHost::Name(name) = CanonicalHost::parse(hostname)? else {
                return Err(Error::bad_parameter("internal app hostname must be a DNS name"));
            };
            if app.trim().is_empty() || app.len() > 1024 || app.chars().any(char::is_control) {
                return Err(Error::bad_parameter("invalid internal application identity"));
            }
            let identity: Arc<str> = Arc::from(app.as_str());
            app_identities.insert(identity.clone());
            if apps.insert(name, identity).is_some() {
                return Err(Error::bad_parameter("duplicate canonical internal app hostname"));
            }
        }
        Ok(Self { mode: policy.mode, names, addresses, networks, internal_apps: apps, app_identities })
    }

    pub fn internal_apps(&self) -> &BTreeMap<Arc<str>, Arc<str>> {
        &self.internal_apps
    }

    pub fn contains_app(&self, identity: &str) -> bool {
        self.app_identities.contains(identity)
    }

    pub fn classify(&self, host: &CanonicalHost) -> EgressDecision {
        if let CanonicalHost::Name(name) = host {
            if let Some(app) = self.internal_apps.get(name) {
                return EgressDecision::InternalApp(app.clone());
            }
        }
        if self.mode == EgressMode::Unrestricted {
            return EgressDecision::ForwardExternal;
        }
        match host {
            CanonicalHost::Ip(ip) if self.addresses.contains(ip)
                || self.networks.iter().any(|network| network.contains(ip)) =>
                    return EgressDecision::ForwardExternal,
            CanonicalHost::Name(name) => {
                if self.names.contains(name) {
                    return EgressDecision::ForwardExternal;
                }
                // Only actual DNS label suffixes participate; IPs never reach this branch.
                for (offset, _) in name.match_indices('.') {
                    if self.names.contains(&name[offset + 1..]) {
                        return EgressDecision::ForwardExternal;
                    }
                }
            }
            _ => {}
        }
        EgressDecision::Drop
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_normalizes_idna_but_not_ambiguous_numeric_hosts() -> Result<()> {
        let policy = DestinationPolicy::compile(
            &EgressPolicy::restricted(vec!["BÜCHER.example".into(), "192.0.2.10".into()]),
            &BTreeMap::from([("grafana".into(), "grafana".into())]),
        )?;
        for name in ["xn--bcher-kva.example", "api.BÜCHER.example.", "192.0.2.10"] {
            assert_eq!(policy.classify(&CanonicalHost::parse(name)?), EgressDecision::ForwardExternal);
        }
        for name in ["evil-xn--bcher-kva.example", "xn--bcher-kva.example.evil", "192.0.2.11"] {
            assert_eq!(policy.classify(&CanonicalHost::parse(name)?), EgressDecision::Drop);
        }
        assert_eq!(policy.classify(&CanonicalHost::parse("GRAFANA")?), EgressDecision::InternalApp(Arc::from("grafana")));
        for invalid in ["127.1", "0177.0.0.1", "2130706433", "example..com", "example.com:80", "example.com/path", " example.com", "*.example.com"] {
            assert!(CanonicalHost::parse(invalid).is_err(), "accepted {invalid}");
        }
        Ok(())
    }

    #[test]
    fn unrestricted_still_prioritizes_internal_app_identity() -> Result<()> {
        let policy = DestinationPolicy::compile(&EgressPolicy::unrestricted(), &BTreeMap::from([("app".into(), "App".into())]))?;
        assert_eq!(policy.classify(&CanonicalHost::parse("APP.")?), EgressDecision::InternalApp(Arc::from("App")));
        assert_eq!(policy.classify(&CanonicalHost::parse("external.example")?), EgressDecision::ForwardExternal);
        Ok(())
    }
}
