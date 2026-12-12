use std::collections::HashMap;
use std::net::IpAddr;

use super::decode::Request;
use super::{CLASS_IN, DO, EdnsResponse, Name, RData, Record, Reply, TYPE_OPT};

pub(super) fn reply(
    request: &Request,
    reply: &Reply,
    edns: Option<EdnsResponse>,
    packet_limit: usize,
) -> Option<Vec<u8>> {
    let mut encoder = Encoder::new();
    let mut flags = 0x8000 | u16::from(reply.rcode & 0x0f);
    if request.recursion_desired {
        flags |= 0x0100;
    }
    if reply.aa {
        flags |= 0x0400;
    }

    let opt = edns.map(encode_opt).unwrap_or_default();
    let limit = packet_limit.checked_sub(opt.len())?;
    encoder.name(&request.question.name);
    encoder.u16(request.question.qtype);
    encoder.u16(request.question.qclass);
    if encoder.packet.len() > limit {
        return None;
    }

    let mut counts = [0; 3];
    for (index, records) in [&reply.answers, &reply.authority, &reply.additional]
        .into_iter()
        .enumerate()
    {
        let written = encoder.section(records, limit)?;
        counts[index] = u16::try_from(written).ok()?;
        if written < records.len() && index != 2 {
            flags |= 0x0200;
            break;
        }
    }
    if !opt.is_empty() {
        counts[2] = counts[2].checked_add(1)?;
        encoder.packet.extend(opt);
    }
    for (index, value) in [request.id, flags, 1, counts[0], counts[1], counts[2]]
        .into_iter()
        .enumerate()
    {
        encoder.write_u16(index * 2, value);
    }
    Some(encoder.packet)
}

fn encode_opt(edns: EdnsResponse) -> Vec<u8> {
    let (payload, ttl, data) = match edns {
        EdnsResponse::BadVersion => (0u16, 16u32 << 24, Vec::new()),
        EdnsResponse::Dnssec => (1280, u32::from(DO), Vec::new()),
        EdnsResponse::ClientSubnet(subnet) => {
            let (family, address) = match subnet.address {
                IpAddr::V4(value) => (1u16, value.octets().to_vec()),
                IpAddr::V6(value) => (2, value.octets().to_vec()),
            };
            let address = &address[..usize::from(subnet.prefix.div_ceil(8))];
            let mut data = Vec::with_capacity(8 + address.len());
            data.extend(8u16.to_be_bytes());
            data.extend((4 + address.len() as u16).to_be_bytes());
            data.extend(family.to_be_bytes());
            data.extend([subnet.prefix, subnet.prefix]);
            data.extend(address);
            (1280, 0, data)
        }
    };
    let mut record = vec![0];
    record.extend(TYPE_OPT.to_be_bytes());
    record.extend(payload.to_be_bytes());
    record.extend(ttl.to_be_bytes());
    record.extend((data.len() as u16).to_be_bytes());
    record.extend(data);
    record
}

struct Encoder {
    packet: Vec<u8>,
    names: HashMap<Name, u16>,
}

impl Encoder {
    fn new() -> Self {
        Self {
            packet: vec![0; 12],
            names: HashMap::new(),
        }
    }

    fn u16(&mut self, value: u16) {
        self.packet.extend(value.to_be_bytes());
    }

    fn u32(&mut self, value: u32) {
        self.packet.extend(value.to_be_bytes());
    }

    fn write_u16(&mut self, at: usize, value: u16) {
        self.packet[at..at + 2].copy_from_slice(&value.to_be_bytes());
    }

    fn name(&mut self, name: &Name) {
        for (index, label) in name.0.iter().enumerate() {
            let suffix = Name(name.0[index..].to_vec());
            if let Some(position) = self.names.get(&suffix) {
                self.u16(0xc000 | position);
                return;
            }
            if self.packet.len() < 0x4000 {
                self.names.insert(suffix, self.packet.len() as u16);
            }
            self.packet.push(label.len() as u8);
            self.packet.extend(label);
        }
        self.packet.push(0);
    }

    fn record(&mut self, record: &Record) -> Option<()> {
        self.name(&record.owner);
        self.u16(record.data.record_type());
        self.u16(CLASS_IN);
        self.u32(record.ttl);
        let length_at = self.packet.len();
        self.u16(0);
        match &record.data {
            RData::A(address) => self.packet.extend(address.octets()),
            RData::Aaaa(address) => self.packet.extend(address.octets()),
            RData::Cname(name) | RData::Ns(name) => self.name(name),
            RData::Soa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } => {
                self.name(mname);
                self.name(rname);
                for value in [serial, refresh, retry, expire, minimum] {
                    self.u32(*value);
                }
            }
            RData::Txt(chunks) => {
                for chunk in chunks {
                    self.packet.push(u8::try_from(chunk.len()).ok()?);
                    self.packet.extend(chunk);
                }
            }
            RData::Opaque { data, .. } => self.packet.extend(data),
        }
        let length = u16::try_from(self.packet.len() - length_at - 2).ok()?;
        self.write_u16(length_at, length);
        Some(())
    }

    fn section(&mut self, records: &[Record], limit: usize) -> Option<usize> {
        let mut written = 0;
        for rrset in records.chunk_by(same_rrset) {
            let start = self.packet.len();
            for record in rrset {
                self.record(record)?;
                if self.packet.len() > limit {
                    // Truncate the entire RRset. No compressed names added by
                    // this RRset will be used after the section is truncated.
                    self.packet.truncate(start);
                    return Some(written);
                }
            }
            written += rrset.len();
        }
        Some(written)
    }
}

fn same_rrset(a: &Record, b: &Record) -> bool {
    a.owner == b.owner && covered_type(&a.data) == covered_type(&b.data)
}

fn covered_type(data: &RData) -> u16 {
    match data {
        RData::Opaque {
            rtype: 24 | 46,
            data,
        } if data.len() >= 2 => u16::from_be_bytes([data[0], data[1]]),
        _ => data.record_type(),
    }
}
