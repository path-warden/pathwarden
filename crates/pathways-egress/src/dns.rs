//! DNS answers are policy decisions, not hostname assertions supplied by guest payloads.

use std::{collections::{BTreeMap, BTreeSet}, net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr}, sync::Arc,
    time::Duration};
use async_trait::async_trait;
use hickory_proto::{op::{Message, MessageType, OpCode, ResponseCode}, rr::{DNSClass, RData, Record, RecordType},
    serialize::binary::{BinEncodable, BinEncoder}};
use pw_errs::{Error, Result};
use sha2::{Digest, Sha256};
use tokio::time::Instant;
use crate::{decision::{CanonicalHost, DestinationPolicy, EgressDecision, MAX_DNS_ENTRIES}, forward::DialTarget};

pub const MAX_DNS_WIRE: usize = 1232;
const MAX_ANSWERS: usize = 32;
const CACHE_TTL: Duration = Duration::from_secs(5);
const LOOKUP_DEADLINE: Duration = Duration::from_secs(2);

#[async_trait]
pub trait NameResolver: Send + Sync {
    /// Trusted resolver results, never records copied out of a guest DNS message.
    async fn lookup(&self, name: &str) -> Result<Vec<IpAddr>>;
}

pub struct SystemResolver(hickory_resolver::TokioResolver);

impl SystemResolver {
    pub fn new() -> Result<Self> {
        let mut builder = hickory_resolver::TokioResolver::builder_tokio().map_err(Error::unavailable)?;
        let options = builder.options_mut();
        options.ip_strategy = hickory_resolver::config::LookupIpStrategy::Ipv4AndIpv6;
        options.timeout = LOOKUP_DEADLINE;
        options.attempts = 1;
        options.num_concurrent_reqs = 1;
        // The policy cache owns bounded bindings. A second cache must not hide rebinding
        // from the post-admission DNS refresh.
        options.cache_size = 0;
        builder.build().map(Self).map_err(Error::unavailable)
    }
}

#[async_trait]
impl NameResolver for SystemResolver {
    async fn lookup(&self, name: &str) -> Result<Vec<IpAddr>> {
        let results = tokio::time::timeout(LOOKUP_DEADLINE, self.0.lookup_ip(name)).await
            .map_err(|_| Error::unavailable("DNS lookup deadline"))?.map_err(Error::unavailable)?;
        let mut addresses = Vec::with_capacity(MAX_ANSWERS);
        for address in results.iter() {
            let address = address.to_canonical();
            if !addresses.contains(&address) {
                if addresses.len() == MAX_ANSWERS {
                    return Err(Error::unavailable("DNS answer exceeds address capacity"));
                }
                addresses.push(address);
            }
        }
        Ok(addresses)
    }
}

struct CachedName {
    addresses: Vec<IpAddr>,
    expires: Instant,
}

pub struct DnsResolver {
    policy: Arc<DestinationPolicy>,
    resolver: Arc<dyn NameResolver>,
    // Historical aliases remain reserved until this runtime stops. Policy updates can
    // remove access, but cannot redirect a guest's cached old alias to a different app.
    aliases: BTreeMap<IpAddr, Arc<str>>,
    app_addresses: BTreeMap<Arc<str>, [IpAddr; 2]>,
    names: BTreeMap<Arc<str>, CachedName>,
    reverse: BTreeMap<IpAddr, BTreeSet<Arc<str>>>,
    expirations: BTreeSet<(Instant, Arc<str>)>,
    cached_addresses: usize,
}

impl DnsResolver {
    pub fn new(policy: Arc<DestinationPolicy>, resolver: Arc<dyn NameResolver>) -> Result<Self> {
        let mut this = Self { policy: policy.clone(), resolver, aliases: BTreeMap::new(),
            app_addresses: BTreeMap::new(), names: BTreeMap::new(), reverse: BTreeMap::new(),
            expirations: BTreeSet::new(), cached_addresses: 0 };
        this.install_policy(policy)?;
        Ok(this)
    }

    pub fn install_policy(&mut self, policy: Arc<DestinationPolicy>) -> Result<()> {
        let mut aliases = self.aliases.clone();
        let mut apps = self.app_addresses.clone();
        for name in policy.internal_apps().values() {
            if apps.contains_key(name) { continue; }
            if aliases.len() + 2 > MAX_DNS_ENTRIES {
                return Err(Error::unavailable("internal DNS alias capacity exhausted"));
            }
            let digest = Sha256::digest(name.as_bytes());
            let v4 = Ipv4Addr::from(u32::from(Ipv4Addr::new(100, 64, 0, 0))
                | (u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) & 0x003f_ffff));
            let mut v6 = [0xfd, 0x64, 0x70, 0x61, 0x74, 0x68, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0];
            v6[8..].copy_from_slice(&digest[8..16]);
            let addresses = [IpAddr::V4(v4), IpAddr::V6(Ipv6Addr::from(v6))];
            for address in addresses {
                if aliases.contains_key(&address) {
                    return Err(Error::access_denied("internal app DNS alias collision"));
                }
                aliases.insert(address, name.clone());
            }
            apps.insert(name.clone(), addresses);
        }
        self.policy = policy;
        self.aliases = aliases;
        self.app_addresses = apps;
        self.names.clear();
        self.reverse.clear();
        self.expirations.clear();
        self.cached_addresses = 0;
        Ok(())
    }

    /// Select a target using only current policy and trusted cached bindings.
    /// This is synchronous so callers can perform session admission before I/O.
    pub fn candidate(&mut self, original: SocketAddr) -> Result<DialTarget> {
        let address = original.ip().to_canonical();
        if let Some(name) = self.aliases.get(&address) {
            if self.policy.contains_app(name) {
                return Ok(DialTarget::InternalApp { name: name.clone(), original });
            }
            return Err(Error::access_denied("internal app access was revoked"));
        }
        if synthetic(address) { return Err(Error::access_denied("unassigned internal app address")); }
        if self.policy.classify(&CanonicalHost::Ip(address)) == EgressDecision::ForwardExternal {
            return Ok(DialTarget::External { address: original, name: None });
        }
        self.expire();
        let name = self.reverse.get(&address).and_then(BTreeSet::first).cloned()
            .ok_or_else(|| Error::access_denied("original destination has no current DNS or IP grant"))?;
        if self.policy.classify(&CanonicalHost::Name(name.clone())) != EgressDecision::ForwardExternal {
            return Err(Error::access_denied("DNS name no longer allowed"));
        }
        Ok(DialTarget::External { address: original, name: Some(name) })
    }

    /// Revalidate a cached hostname binding after session admission.
    pub async fn refresh_destination(&mut self, target: &DialTarget) -> Result<()> {
        let DialTarget::External { address, name: Some(name) } = target else {
            if let DialTarget::InternalApp { name, .. } = target {
                if !self.policy.contains_app(name) {
                    return Err(Error::access_denied("internal app access was revoked"));
                }
            }
            return Ok(());
        };
        if self.policy.classify(&CanonicalHost::Name(name.clone())) != EgressDecision::ForwardExternal {
            return Err(Error::access_denied("DNS name no longer allowed"));
        }
        let current = self.lookup(name).await?;
        if !current.contains(&address.ip().to_canonical()) {
            self.remove_name(name);
            return Err(Error::access_denied("DNS destination changed before flow admission"));
        }
        self.cache(name.clone(), current)?;
        Ok(())
    }

    async fn lookup(&self, name: &str) -> Result<Vec<IpAddr>> {
        let mut addresses = tokio::time::timeout(LOOKUP_DEADLINE, self.resolver.lookup(name)).await
            .map_err(|_| Error::unavailable("DNS lookup timed out"))??;
        if addresses.len() > MAX_ANSWERS { return Err(Error::unavailable("DNS answer exceeds address capacity")); }
        for address in &mut addresses { *address = address.to_canonical(); }
        addresses.sort_unstable();
        addresses.dedup();
        if addresses.is_empty() || addresses.iter().any(|ip| ip.is_unspecified() || ip.is_multicast() || synthetic(*ip)) {
            return Err(Error::access_denied("DNS returned no usable external addresses"));
        }
        Ok(addresses)
    }

    fn remove_name(&mut self, name: &Arc<str>) {
        if let Some(cached) = self.names.remove(name) {
            self.expirations.remove(&(cached.expires, name.clone()));
            self.cached_addresses -= cached.addresses.len();
            for address in cached.addresses {
                if let Some(names) = self.reverse.get_mut(&address) {
                    names.remove(name);
                    if names.is_empty() { self.reverse.remove(&address); }
                }
            }
        }
    }

    fn expire(&mut self) {
        let now = Instant::now();
        while let Some((expires, name)) = self.expirations.first() {
            if *expires > now { break; }
            let name = name.clone();
            self.remove_name(&name);
        }
    }

    fn cache(&mut self, name: Arc<str>, addresses: Vec<IpAddr>) -> Result<()> {
        self.expire();
        let previous = self.names.get(&name).map_or(0, |cached| cached.addresses.len());
        if self.aliases.len() + self.cached_addresses - previous + addresses.len() > MAX_DNS_ENTRIES {
            return Err(Error::unavailable("DNS state capacity exhausted"));
        }
        self.remove_name(&name);
        let expires = Instant::now() + CACHE_TTL;
        for address in &addresses { self.reverse.entry(*address).or_default().insert(name.clone()); }
        self.cached_addresses += addresses.len();
        self.expirations.insert((expires, name.clone()));
        self.names.insert(name, CachedName { addresses, expires });
        Ok(())
    }

    /// One bounded DNS message, shared by UDP and length-framed TCP DNS handlers.
    /// Header counts are bounded before the library decoder can allocate record vectors.
    pub async fn answer(&mut self, wire: &[u8], output: &mut Vec<u8>) -> Result<()> {
        if wire.len() < 12 || wire.len() > MAX_DNS_WIRE
            || wire[4..6] != [0, 1] || wire[6..10] != [0, 0, 0, 0]
            || u16::from_be_bytes([wire[10], wire[11]]) > 1 {
            return Err(Error::bad_parameter("invalid or oversized DNS question"));
        }
        let mut request = Message::from_vec(wire).map_err(Error::bad_parameter)?;
        if request.metadata.message_type != MessageType::Query || request.metadata.op_code != OpCode::Query {
            return Err(Error::access_denied("unsupported DNS operation"));
        }
        let mut response = Message::response(request.metadata.id, OpCode::Query);
        response.metadata.recursion_desired = request.metadata.recursion_desired;
        response.metadata.recursion_available = true;
        let query = request.queries.pop().ok_or_else(|| Error::bad_parameter("missing DNS question"))?;
        if query.query_class != DNSClass::IN || !matches!(query.query_type, RecordType::A | RecordType::AAAA) {
            response.metadata.response_code = ResponseCode::NotImp;
        } else {
            let host = CanonicalHost::parse(&query.name.to_ascii());
            let addresses = match host {
                Err(_) => { response.metadata.response_code = ResponseCode::FormErr; None }
                Ok(host) => match self.policy.classify(&host) {
                    EgressDecision::Drop => { response.metadata.response_code = ResponseCode::Refused; None }
                    EgressDecision::InternalApp(name) => self.app_addresses.get(&name).map(|v| v.iter().copied().filter(|address| match query.query_type {
                        RecordType::A => address.is_ipv4(), RecordType::AAAA => address.is_ipv6(), _ => false,
                    }).collect()),
                    EgressDecision::ForwardExternal => match host {
                        CanonicalHost::Ip(address) => Some(vec![address]),
                        CanonicalHost::Name(name) => match self.lookup(&name).await {
                            Ok(addresses) => {
                                let offered: Vec<IpAddr> = addresses.iter().copied().filter(|address| match query.query_type {
                                    RecordType::A => address.is_ipv4(), RecordType::AAAA => address.is_ipv6(), _ => false,
                                }).collect();
                                if offered.is_empty() { None } else {
                                    match self.cache(name, addresses) {
                                        Ok(()) => Some(offered),
                                        Err(_) => { response.metadata.response_code = ResponseCode::ServFail; None }
                                    }
                                }
                            }
                            Err(_) => { response.metadata.response_code = ResponseCode::ServFail; None }
                        }
                    },
                },
            };
            if let Some(addresses) = addresses {
                for address in addresses {
                    let data = match (query.query_type, address) {
                        (RecordType::A, IpAddr::V4(address)) => RData::A(hickory_proto::rr::rdata::A(address)),
                        (RecordType::AAAA, IpAddr::V6(address)) => RData::AAAA(hickory_proto::rr::rdata::AAAA(address)),
                        _ => continue,
                    };
                    response.add_answer(Record::from_rdata(query.name.clone(), CACHE_TTL.as_secs() as u32, data));
                }
            }
        }
        response.add_query(query);
        output.clear();
        let mut encoder = BinEncoder::new(output);
        encoder.set_max_size(MAX_DNS_WIRE as u16);
        response.emit(&mut encoder).map_err(Error::unavailable)
    }
}

fn synthetic(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => u32::from(ip) & 0xffc0_0000 == u32::from(Ipv4Addr::new(100, 64, 0, 0)),
        IpAddr::V6(ip) => ip.segments()[..4] == [0xfd64, 0x7061, 0x7468, 0xffff],
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use pw_pathways::EgressPolicy;
    struct FixedResolver { answers: Mutex<Vec<IpAddr>> }
    #[async_trait]
    impl NameResolver for FixedResolver {
        async fn lookup(&self, _name: &str) -> Result<Vec<IpAddr>> {
            self.answers.lock().map(|answers| answers.clone()).map_err(|_| Error::unavailable("resolver lock poisoned"))
        }
    }
    fn resolver(answers: Vec<IpAddr>) -> Result<(DnsResolver, Arc<FixedResolver>)> {
        let policy = Arc::new(DestinationPolicy::compile(&EgressPolicy::restricted(vec!["example.com".to_owned()]), &BTreeMap::new())?);
        let trusted = Arc::new(FixedResolver { answers: Mutex::new(answers) });
        Ok((DnsResolver::new(policy, trusted.clone())?, trusted))
    }
    #[tokio::test]
    async fn sequential_a_and_aaaa_answers_preserve_both_destination_grants() -> Result<()> {
        let ipv4 = Ipv4Addr::new(203, 0, 113, 7);
        let ipv6 = "2001:db8::7".parse::<Ipv6Addr>().map_err(Error::bad_parameter)?;
        let addresses = [IpAddr::V4(ipv4), IpAddr::V6(ipv6)];
        for order in [[RecordType::A, RecordType::AAAA], [RecordType::AAAA, RecordType::A]] {
            let (mut dns, _) = resolver(addresses.to_vec())?;
            for record_type in order {
                let query = Message::query().add_query(hickory_proto::op::Query::query(
                    hickory_proto::rr::Name::from_ascii("example.com.").map_err(Error::bad_parameter)?,
                    record_type)).to_vec().map_err(Error::bad_parameter)?;
                let mut wire = Vec::new();
                dns.answer(&query, &mut wire).await?;
                let response = Message::from_vec(&wire).map_err(Error::bad_parameter)?;
                let expected = match record_type {
                    RecordType::A => RData::A(hickory_proto::rr::rdata::A(ipv4)),
                    _ => RData::AAAA(hickory_proto::rr::rdata::AAAA(ipv6)),
                };
                assert_eq!(response.metadata.response_code, ResponseCode::NoError);
                assert_eq!(response.answers.iter().map(|record| &record.data).collect::<Vec<_>>(), [&expected]);
            }
            // Check both before refreshing either: refresh itself replaces the complete binding.
            for address in addresses {
                let original = SocketAddr::new(address, 443);
                assert!(matches!(dns.candidate(original)?,
                    DialTarget::External { address: destination, name: Some(name) }
                    if destination == original && name.as_ref() == "example.com"));
            }
            assert!(dns.candidate(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8)), 443)).is_err());
        }
        Ok(())
    }
    #[tokio::test]
    async fn refresh_rejects_rebinding_and_removes_old_binding() -> Result<()> {
        let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        let other = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8));
        let (mut dns, trusted) = resolver(vec![address])?;
        dns.cache(Arc::from("example.com"), vec![address])?;
        let target = dns.candidate(SocketAddr::new(address, 443))?;
        trusted.answers.lock().map_err(|_| Error::unavailable("resolver lock poisoned"))?.clone_from(&vec![other]);
        assert!(dns.refresh_destination(&target).await.is_err());
        assert!(dns.candidate(SocketAddr::new(address, 443)).is_err());
        Ok(())
    }
    #[tokio::test]
    async fn policy_revocation_is_checked_after_candidate() -> Result<()> {
        let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        let (mut dns, _) = resolver(vec![address])?;
        dns.cache(Arc::from("example.com"), vec![address])?;
        let target = dns.candidate(SocketAddr::new(address, 443))?;
        let revoked = Arc::new(DestinationPolicy::compile(&EgressPolicy::restricted(Vec::<String>::new()), &BTreeMap::new())?);
        dns.install_policy(revoked)?;
        assert!(dns.refresh_destination(&target).await.is_err());
        Ok(())
    }
    #[tokio::test]
    async fn dns_alias_preserves_app_identity_and_cannot_retarget_cached_addresses() -> Result<()> {
        fn address(wire: &[u8]) -> Result<SocketAddr> {
            let response = Message::from_vec(wire).map_err(Error::bad_parameter)?;
            let answer = response.answers.first().ok_or_else(|| Error::unavailable("missing app DNS answer"))?;
            match &answer.data {
                RData::A(address) => Ok(SocketAddr::new(IpAddr::V4(address.0), 8443)),
                _ => Err(Error::unavailable("unexpected app DNS answer")),
            }
        }
        let policy = Arc::new(DestinationPolicy::compile(&EgressPolicy::unrestricted(),
            &BTreeMap::from([("UI.BÜCHER.example".into(), "Grafana Dashboard".into())]))?);
        let trusted = Arc::new(FixedResolver { answers: Mutex::new(Vec::new()) });
        let mut dns = DnsResolver::new(policy, trusted)?;
        let query = Message::query().add_query(hickory_proto::op::Query::query(
            hickory_proto::rr::Name::from_ascii("UI.XN--BCHER-KVA.EXAMPLE.").map_err(Error::bad_parameter)?,
            RecordType::A)).to_vec().map_err(Error::bad_parameter)?;
        let mut answer = Vec::new();
        dns.answer(&query, &mut answer).await?;
        let original = address(&answer)?;
        let target = dns.candidate(original)?;
        assert!(matches!(&target, DialTarget::InternalApp { name, original: destination }
            if name.as_ref() == "Grafana Dashboard" && *destination == original));

        let replacement = Arc::new(DestinationPolicy::compile(&EgressPolicy::unrestricted(),
            &BTreeMap::from([("ui.xn--bcher-kva.example".into(), "Other App".into())]))?);
        dns.install_policy(replacement)?;
        assert!(dns.refresh_destination(&target).await.is_err());
        assert!(dns.candidate(original).is_err());
        dns.answer(&query, &mut answer).await?;
        let next = address(&answer)?;
        assert_ne!(next, original);
        assert!(matches!(dns.candidate(next)?, DialTarget::InternalApp { name, original: destination }
            if name.as_ref() == "Other App" && destination == next));
        Ok(())
    }
    #[test]
    fn cache_capacity_is_hard_bounded() -> Result<()> {
        let (mut dns, _) = resolver(vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))])?;
        for index in 0..MAX_DNS_ENTRIES {
            let name: Arc<str> = format!("host-{index}.example.com").into();
            let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, (index % 254 + 1) as u8));
            dns.cache(name, vec![address])?;
        }
        assert!(dns.cache(Arc::from("overflow.example.com"), vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))]).is_err());
        Ok(())
    }
    #[tokio::test]
    async fn malformed_wire_is_rejected_before_decode() -> Result<()> {
        let (mut dns, _) = resolver(vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))])?;
        let mut output = Vec::new();
        assert!(dns.answer(&[0; 11], &mut output).await.is_err());
        assert!(dns.answer(&[0; MAX_DNS_WIRE + 1], &mut output).await.is_err());
        Ok(())
    }
}
