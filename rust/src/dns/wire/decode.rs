use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{ClientSubnet, DO, Name, Question, TYPE_OPT};

pub(super) struct Request {
    pub id: u16,
    pub recursion_desired: bool,
    pub question: Question,
    pub edns: Option<Edns>,
}

pub(super) struct Edns {
    pub payload: u16,
    pub version: u8,
    pub do_bit: bool,
    pub subnet: Option<ClientSubnet>,
}

pub(super) fn parse(bytes: &[u8]) -> Option<Request> {
    let mut reader = Reader::new(bytes);
    let id = reader.u16()?;
    let flags = reader.u16()?;
    let question_count = reader.u16()?;
    let answer_count = reader.u16()?;
    let authority_count = reader.u16()?;
    let additional_count = reader.u16()?;
    if question_count == 0 {
        return None;
    }
    let question = reader.question()?;
    for _ in 1..question_count {
        reader.question()?;
    }
    for _ in 0..usize::from(answer_count) + usize::from(authority_count) {
        reader.record()?;
    }
    let mut edns = None;
    for _ in 0..additional_count {
        let (owner, rtype, class, ttl, data) = reader.record()?;
        if rtype == TYPE_OPT {
            if !owner.is_root() {
                return None;
            }
            let option = Edns {
                payload: class,
                version: (ttl >> 16) as u8,
                do_bit: ttl as u16 & DO != 0,
                subnet: parse_options(data)?,
            };
            // dnsjava's getOPT returns the first OPT in the Additional section.
            edns.get_or_insert(option);
        }
    }
    Some(Request {
        id,
        recursion_desired: flags & 0x0100 != 0,
        question,
        edns,
    })
}

fn parse_options(bytes: &[u8]) -> Option<Option<ClientSubnet>> {
    let mut options = Reader::new(bytes);
    let mut subnet = None;
    let mut longest = 0;
    while options.pos < bytes.len() {
        let code = options.u16()?;
        let length = usize::from(options.u16()?);
        let data = options.take(length)?;
        if code == 8 {
            let option = parse_subnet(data)?;
            if option.prefix > longest {
                longest = option.prefix;
                subnet = Some(option);
            }
        }
    }
    Some(subnet)
}

fn parse_subnet(bytes: &[u8]) -> Option<ClientSubnet> {
    let mut option = Reader::new(bytes);
    let family = option.u16()?;
    let maximum = match family {
        1 => 32,
        2 => 128,
        _ => return None,
    };
    let [prefix, scope] = *option.take(2)?.first_chunk()?;
    let address_bytes = bytes.get(4..)?;
    if prefix > maximum || scope > maximum || address_bytes.len() != usize::from(prefix.div_ceil(8))
    {
        return None;
    }
    let padding = (8 - prefix % 8) % 8;
    if address_bytes
        .last()
        .is_some_and(|last| u16::from(*last) & ((1 << padding) - 1) != 0)
    {
        return None;
    }
    let mut octets = [0; 16];
    octets[..address_bytes.len()].copy_from_slice(address_bytes);
    let address = if family == 1 {
        IpAddr::V4(Ipv4Addr::from(*octets.first_chunk::<4>()?))
    } else {
        IpAddr::V6(Ipv6Addr::from(octets))
    };
    Some(ClientSubnet { address, prefix })
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(length)?;
        let bytes = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(bytes)
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(*self.take(2)?.first_chunk()?))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(*self.take(4)?.first_chunk()?))
    }

    fn question(&mut self) -> Option<Question> {
        Some(Question {
            name: self.name()?,
            qtype: self.u16()?,
            qclass: self.u16()?,
        })
    }

    fn record(&mut self) -> Option<(Name, u16, u16, u32, &'a [u8])> {
        let owner = self.name()?;
        let rtype = self.u16()?;
        let class = self.u16()?;
        let ttl = self.u32()?;
        let length = usize::from(self.u16()?);
        Some((owner, rtype, class, ttl, self.take(length)?))
    }

    fn name(&mut self) -> Option<Name> {
        let mut at = self.pos;
        let mut jump_ceiling = at;
        let mut labels = Vec::new();
        let mut expanded_size = 1;
        loop {
            let size = *self.bytes.get(at)?;
            match size {
                0 => {
                    if jump_ceiling == self.pos {
                        self.pos = at + 1;
                    }
                    return Some(Name(labels));
                }
                1..=63 => {
                    let end = at + usize::from(size) + 1;
                    expanded_size += usize::from(size) + 1;
                    if expanded_size > 255 {
                        return None;
                    }
                    labels.push(self.bytes.get(at + 1..end)?.to_vec());
                    at = end;
                }
                192..=255 => {
                    let target =
                        usize::from(u16::from_be_bytes([size & 0x3f, *self.bytes.get(at + 1)?]));
                    if target < 12 || target >= jump_ceiling {
                        return None;
                    }
                    if jump_ceiling == self.pos {
                        self.pos = at + 2;
                    }
                    jump_ceiling = target;
                    at = target;
                }
                _ => return None,
            }
        }
    }
}
