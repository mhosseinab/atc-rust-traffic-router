//! DNS message adaptation and encoding for the authoritative service.

mod decode;
mod encode;
mod name;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

pub use name::{Name, NameError};

const CLASS_IN: u16 = 1;
const CLASS_ANY: u16 = 255;
const TYPE_SIG: u16 = 24;
const TYPE_OPT: u16 = 41;
const TYPE_RRSIG: u16 = 46;
const TYPE_ANY: u16 = 255;
const DO: u16 = 0x8000;
pub(crate) const UDP_REQUEST_LIMIT: usize = 512;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Transport {
    Udp,
    Tcp,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DnsRejection {
    Malformed,
    Oversized,
    UnsupportedClass,
    UnsupportedEdnsVersion,
    IncompleteFrame,
    Timeout,
    Capacity,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Question {
    pub name: Name,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Query {
    pub question: Question,
    pub client: IpAddr,
    pub peer: IpAddr,
    pub transport: Transport,
    pub do_bit: bool,
}

impl Query {
    /// The pinned name server asks the authority for ANY on a signature query.
    pub fn lookup_type(&self) -> u16 {
        if self.signatures_only() {
            TYPE_ANY
        } else {
            self.question.qtype
        }
    }

    fn signatures_only(&self) -> bool {
        matches!(self.question.qtype, TYPE_SIG | TYPE_RRSIG)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Record {
    pub owner: Name,
    pub ttl: u32,
    pub data: RData,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(Name),
    Ns(Name),
    Soa {
        mname: Name,
        rname: Name,
        serial: u32,
        refresh: u32,
        retry: u32,
        expire: u32,
        minimum: u32,
    },
    Txt(Vec<Vec<u8>>),
    /// Wire data containing no compression pointers into another message.
    Opaque {
        rtype: u16,
        data: Vec<u8>,
    },
}

impl RData {
    pub fn record_type(&self) -> u16 {
        match self {
            Self::A(_) => 1,
            Self::Aaaa(_) => 28,
            Self::Cname(_) => 5,
            Self::Ns(_) => 2,
            Self::Soa { .. } => 6,
            Self::Txt(_) => 16,
            Self::Opaque { rtype, .. } => *rtype,
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Reply {
    pub rcode: u8,
    pub aa: bool,
    pub answers: Vec<Record>,
    pub authority: Vec<Record>,
    pub additional: Vec<Record>,
}

pub trait Resolver: Send + Sync {
    /// Hold one serving generation throughout the wire request when needed.
    fn pin(&self) -> Option<Box<dyn Resolver + '_>> {
        None
    }

    fn ecs_enabled(&self, _question: &Question) -> bool {
        false
    }

    fn resolve(&self, query: &Query) -> Reply;

    fn observes_wire(&self) -> bool {
        false
    }

    fn resolve_wire(&self, query: &Query, _started: Option<Instant>) -> Reply {
        self.resolve(query)
    }

    fn rejected(&self, _transport: Transport, _reason: DnsRejection, _elapsed: Duration) {}
}

#[derive(Clone, Copy)]
struct ClientSubnet {
    address: IpAddr,
    prefix: u8,
}

#[derive(Clone, Copy)]
enum EdnsResponse {
    BadVersion,
    ClientSubnet(ClientSubnet),
    Dnssec,
}

/// Decode and evaluate one DNS message. A malformed or empty query is silently
/// dropped, matching the pinned listener behavior without a handler exception.
pub fn respond(
    resolver: &dyn Resolver,
    request: &[u8],
    peer: IpAddr,
    transport: Transport,
) -> Option<Vec<u8>> {
    let started = resolver.observes_wire().then(Instant::now);
    respond_started(resolver, request, peer, transport, started)
}

pub(crate) fn reject(
    resolver: &dyn Resolver,
    transport: Transport,
    reason: DnsRejection,
    started: Option<Instant>,
) {
    if let Some(started) = started {
        resolver.rejected(transport, reason, started.elapsed());
    }
}

pub(crate) fn respond_started(
    resolver: &dyn Resolver,
    request: &[u8],
    peer: IpAddr,
    transport: Transport,
    started: Option<Instant>,
) -> Option<Vec<u8>> {
    if transport == Transport::Udp && request.len() > UDP_REQUEST_LIMIT {
        reject(resolver, transport, DnsRejection::Oversized, started);
        return None;
    }
    let Some(request) = decode::parse(request) else {
        reject(resolver, transport, DnsRejection::Malformed, started);
        return None;
    };
    let limit = match transport {
        Transport::Tcp => usize::from(u16::MAX),
        // The pinned UDP handler uses the advertised value without a 512-byte floor.
        Transport::Udp => request
            .edns
            .as_ref()
            .map_or(512, |edns| usize::from(edns.payload)),
    };
    let (reply, edns) = resolve(resolver, &request, peer, transport, started);
    encode::reply(&request, &reply, edns, limit)
}

fn resolve(
    resolver: &dyn Resolver,
    request: &decode::Request,
    peer: IpAddr,
    transport: Transport,
    started: Option<Instant>,
) -> (Reply, Option<EdnsResponse>) {
    if request.edns.as_ref().is_some_and(|edns| edns.version > 0) {
        reject(
            resolver,
            transport,
            DnsRejection::UnsupportedEdnsVersion,
            started,
        );
        return (
            Reply {
                rcode: 4,
                ..Reply::default()
            },
            Some(EdnsResponse::BadVersion),
        );
    }
    if !matches!(request.question.qclass, CLASS_IN | CLASS_ANY) {
        reject(resolver, transport, DnsRejection::UnsupportedClass, started);
        return (
            Reply {
                rcode: 5,
                ..Reply::default()
            },
            None,
        );
    }
    let pinned = resolver.pin();
    let resolver = pinned.as_deref().unwrap_or(resolver);
    let subnet = request
        .edns
        .as_ref()
        .and_then(|edns| edns.subnet)
        .filter(|_| resolver.ecs_enabled(&request.question));
    let query = Query {
        question: request.question.clone(),
        client: subnet.map_or(peer, |subnet| subnet.address),
        peer,
        transport,
        do_bit: request.edns.as_ref().is_some_and(|edns| edns.do_bit),
    };
    let mut reply = resolver.resolve_wire(&query, started);
    if query.signatures_only() {
        for records in [
            &mut reply.answers,
            &mut reply.authority,
            &mut reply.additional,
        ] {
            records.retain(|record| matches!(record.data.record_type(), TYPE_SIG | TYPE_RRSIG));
        }
    }
    let edns = if reply.rcode == 5 {
        None
    } else if let Some(subnet) = subnet {
        // dnsjava serializes the first OPT only when Java added both ECS and DO.
        Some(EdnsResponse::ClientSubnet(subnet))
    } else if query.do_bit && !query.signatures_only() {
        Some(EdnsResponse::Dnssec)
    } else {
        None
    };
    (reply, edns)
}
