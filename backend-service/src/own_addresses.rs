//! Our own addresses in every way they are written: inside an IPv6 address, and
//! in a name; and our domain names. What leaves this installation is asked here:
//! an export (`run_exports/handoff.rs`), a lookup (`domain_intel.rs`) and, as
//! [`Ours`], every answer to a view-only account (`viewer_rule`).
//!
//! `apiary-analysis` asks the same before a lookup (feeds/
//! upstream-reputation-feeds.py). Both read `own-name-vectors.json`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::Range;

use crate::flow_ids::{self, Flow};

/// The IPv4 addresses an IPv6 address may carry: its last 32 bits (NAT64, ISATAP,
/// mapped), and those of 6to4 and Teredo.
fn carried(address: Ipv6Addr) -> Vec<Ipv4Addr> {
    let s = address.segments();
    let pair = |a: u16, b: u16| Ipv4Addr::from((u32::from(a) << 16) | u32::from(b));
    let mut inside = vec![pair(s[6], s[7])];
    match s {
        [0x2002, a, b, ..] => inside.push(pair(a, b)),
        [0x2001, 0, a, b, ..] => inside.extend([pair(a, b), pair(!s[6], !s[7])]),
        _ => {}
    }
    inside
}

/// One number of a dotted address as the parsers of addresses read it: octal
/// behind a zero, or else decimal. The `0x` is taken off before.
fn in_its_base(part: &str) -> Option<u8> {
    match part.strip_prefix('0') {
        Some(octal) if !octal.is_empty() => u8::from_str_radix(octal, 8).ok(),
        _ => part.parse().ok(),
    }
}

/// The address a client reads from the host part of a link: one to four
/// numbers, each decimal, octal or hexadecimal, the last one filling the rest.
fn read_by_clients(host: &str) -> Option<Ipv4Addr> {
    let number = |part: &str| -> Option<u32> {
        let lower = part.to_ascii_lowercase();
        match (lower.strip_prefix("0x"), lower.strip_prefix('0')) {
            (Some(hex), _) => u32::from_str_radix(hex, 16).ok(),
            (None, Some(octal)) if !octal.is_empty() => u32::from_str_radix(octal, 8).ok(),
            _ => lower.parse().ok(),
        }
    };
    if host.len() > 48 {
        return None;
    }
    let parts: Vec<u32> = host.strip_suffix('.').unwrap_or(host).split('.').map(number).collect::<Option<_>>()?;
    let (last, first) = parts.split_last()?;
    if first.len() > 3 || first.iter().any(|part| *part > 255) || u64::from(*last) >= 1u64 << (8 * (4 - first.len())) {
        return None;
    }
    Some(first.iter().enumerate().fold(*last, |all, (at, part)| all | part << (24 - 8 * at)).into())
}

/// Whether a word is a whole address in one number: nobody else's number has
/// these ten digits, so it needs no link around it. The private addresses are
/// left to links.
fn is_one_number(word: &str) -> bool {
    let long = word.len() >= 8 && (word.bytes().all(|byte| byte.is_ascii_digit()) || word.get(..2).is_some_and(|start| start.eq_ignore_ascii_case("0x")));
    long && read_by_clients(word).is_some_and(|ip| crate::run_exports::public(ip.into()))
}

/// The addresses a name writes out, as providers name their lines and as the
/// parsers of addresses read them: four numbers in either order (decimal, octal,
/// or two hex digits each), one number (decimal, hex, twelve digits), the last
/// two or three numbers in one, or an IPv6 address with dashes.
pub(crate) fn written_in(name: &str) -> Vec<IpAddr> {
    let mut found: Vec<Ipv4Addr> = Vec::new();
    let mut either = |[a, b, c, d]: [u8; 4]| found.extend([Ipv4Addr::new(a, b, c, d), Ipv4Addr::new(d, c, b, a)]);
    let parts: Vec<&str> = name.split(['.', '-', '_']).map(|part| part.strip_prefix("0x").unwrap_or(part)).collect();
    let bare: Vec<&str> = parts.iter().map(|part| part.trim_start_matches(|c: char| c.is_ascii_alphabetic())).collect();
    for (four, plain) in parts.windows(4).zip(bare.windows(4)) {
        let read = |part: &[&str], radix: u32| -> Option<[u8; 4]> {
            part.iter().map(|part| u8::from_str_radix(part, radix).ok()).collect::<Option<Vec<u8>>>()?.try_into().ok()
        };
        read(plain, 10).into_iter().for_each(&mut either);
        if let Some(octets) = four.iter().map(|part| in_its_base(part)).collect::<Option<Vec<u8>>>().and_then(|all| all.try_into().ok()) {
            either(octets);
        }
        if four.iter().all(|part| part.len() <= 2) {
            read(four, 16).into_iter().for_each(&mut either);
        }
    }
    let mut whole = |number: u32| either(number.to_be_bytes());
    for part in &parts {
        if part.len() == 8 {
            u32::from_str_radix(part, 16).into_iter().for_each(&mut whole);
        }
    }
    for part in &bare {
        part.parse().ok().filter(|number| *number > 0xff_ffff).into_iter().for_each(&mut whole);
        if part.len() == 12 && part.is_ascii() {
            let groups: Vec<u32> = (0..12).step_by(3).filter_map(|at| part[at..at + 3].parse().ok()).collect();
            if groups.len() == 4 && groups.iter().all(|group| *group < 256) {
                whole(groups.iter().fold(0, |all, group| all << 8 | group));
            }
        }
    }
    let number = |part: &&str| part.parse::<u32>().ok();
    for two in bare.windows(2) {
        if let [Some(a @ 0..=255), Some(rest @ 0x100..=0xff_ffff)] = [number(&two[0]), number(&two[1])] {
            whole(a << 24 | rest);
        }
    }
    for three in bare.windows(3) {
        if let [Some(a @ 0..=255), Some(b @ 0..=255), Some(rest @ 0x100..=0xffff)] = [number(&three[0]), number(&three[1]), number(&three[2])] {
            whole(a << 24 | b << 16 | rest);
        }
    }
    let v6 = name.split('.').filter_map(|label| label.replace('-', ":").parse::<Ipv6Addr>().ok());
    found.into_iter().map(IpAddr::V4).chain(v6.map(IpAddr::V6)).collect()
}

/// Whether an address is ours, also as the IPv4 address inside an IPv6 one.
pub(crate) fn is_ours(address: IpAddr) -> bool {
    let inside = match address {
        IpAddr::V6(v6) => carried(v6),
        IpAddr::V4(_) => Vec::new(),
    };
    std::iter::once(address).chain(inside.into_iter().map(IpAddr::V4)).any(|ip| crate::dashboard::is_self_address(&ip.to_string()))
}

/// Our addresses as one request knows them: read once, asked for every text of
/// its answer. What `is_ours` and `written_in` say, for any text.
#[derive(Clone, Debug, Default)]
pub(crate) struct Ours {
    v4: Vec<(u32, u8)>,
    v6: Vec<(u128, u8)>,
    /// Our domain names, lower case.
    domains: Vec<String>,
}

/// A place in a text that says an address of ours.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Found {
    pub(crate) at: Range<usize>,
    pub(crate) says: Says,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Says {
    Address(IpAddr),
    /// A name of ours, or one that writes an address of ours.
    Name,
    /// The hash of a connection: of our address and the other one (`flow_ids`).
    Flow(Flow),
}

/// Longer runs without a break are a digest, a key or coded bytes.
const LONGEST_NAME: usize = 253;

impl Ours {
    /// The configured addresses and both ends of the tunnel.
    pub(crate) fn configured() -> Ours {
        let mut entries = crate::dashboard::self_addresses();
        entries.push(crate::fleet::tunnel_sensor_ip().to_string());
        Ours { domains: our_domains(), ..Ours::new(&entries) }
    }

    pub(crate) fn new(entries: &[String]) -> Ours {
        let mut ours = Ours::default();
        for (network, bits) in entries.iter().filter_map(|entry| crate::dashboard::parse_entry(entry)) {
            match network {
                IpAddr::V4(net) => ours.v4.push((net.into(), bits)),
                IpAddr::V6(net) => ours.v6.push((net.into(), bits)),
            }
        }
        ours.v4.sort_unstable();
        ours.v4.dedup();
        ours.v6.sort_unstable();
        ours.v6.dedup();
        ours
    }

    fn lists(&self, address: IpAddr) -> bool {
        match address.to_canonical() {
            IpAddr::V4(ip) => self.v4.iter().any(|(net, bits)| (u32::from(ip) ^ net) & mask32(*bits) == 0),
            IpAddr::V6(ip) => self.v6.iter().any(|(net, bits)| (u128::from(ip) ^ net) & mask128(*bits) == 0),
        }
    }

    /// Whether an address is ours, also as the IPv4 address inside an IPv6 one.
    pub(crate) fn has(&self, address: IpAddr) -> bool {
        let inside = match address {
            IpAddr::V6(v6) => carried(v6),
            IpAddr::V4(_) => Vec::new(),
        };
        self.lists(address) || inside.into_iter().any(|ip| self.lists(IpAddr::V4(ip)))
    }

    /// Whether every address of `network`/`bits` is one of ours.
    pub(crate) fn has_network(&self, network: IpAddr, bits: u8) -> bool {
        match network {
            IpAddr::V4(ip) => self.v4.iter().any(|(net, own)| *own <= bits && (u32::from(ip) ^ net) & mask32(*own) == 0),
            IpAddr::V6(ip) => self.v6.iter().any(|(net, own)| *own <= bits && (u128::from(ip) ^ net) & mask128(*own) == 0),
        }
    }

    /// `from..=to` without ours, as ranges. Elasticsearch orders all addresses
    /// in one row, an IPv4 one as the IPv6 address that maps it.
    pub(crate) fn left_of(&self, from: Ipv6Addr, to: Ipv6Addr) -> Vec<(Ipv6Addr, Ipv6Addr)> {
        let mapped = |net: u32| u128::from(Ipv4Addr::from(net).to_ipv6_mapped());
        let mut taken: Vec<(u128, u128)> = self.v4.iter().map(|(net, bits)| (mapped(*net), mapped(net | !mask32(*bits)))).collect();
        taken.extend(self.v6.iter().map(|(net, bits)| (*net, net | !mask128(*bits))));
        taken.sort_unstable();
        let (mut from, to) = (u128::from(from), u128::from(to));
        let mut left = Vec::new();
        for (first, last) in taken {
            if last < from || first > to {
                continue;
            }
            if first > from {
                left.push((from.into(), (first - 1).into()));
            }
            match last.checked_add(1) {
                Some(next) => from = next,
                None => return left,
            }
        }
        if from <= to {
            left.push((from.into(), to.into()));
        }
        left
    }

    /// Every place of `text` that says an address of ours, in order: in any
    /// spelling of an address, with a port or a word at its side, percent-coded,
    /// as the number a client reads from a link, or as a name that writes it.
    pub(crate) fn find(&self, text: &str) -> Vec<Found> {
        if self.domains.is_empty() && !text.bytes().any(|byte| byte.is_ascii_digit() || byte == b':') {
            return Vec::new();
        }
        if !text.contains(['%', '\\']) {
            return self.find_in(text.as_bytes());
        }
        let (read, places) = decoded(text.as_bytes());
        let mut found = self.find_in(&read);
        for one in &mut found {
            one.at = places[one.at.start].start..places[one.at.end - 1].end;
        }
        found
    }

    fn find_in(&self, text: &[u8]) -> Vec<Found> {
        let flows = flow_ids::hashes(text);
        let mut found = Vec::new();
        let mut at = 0;
        while at < text.len() {
            if !in_a_name(text[at]) {
                at += 1;
                continue;
            }
            let length = text[at..].iter().take_while(|byte| in_a_name(**byte)).count();
            let run = at..at + length;
            at = run.end;
            let Ok(name) = std::str::from_utf8(&text[run.clone()]) else { continue };
            let host = name.split(':').next().unwrap_or(name).trim_end_matches('.');
            if !self.domains.is_empty() && host.len() <= LONGEST_NAME && names(&self.domains, &host.trim_start_matches('.').to_ascii_lowercase()) {
                found.push(Found { at: run.start..run.start + host.len(), says: Says::Name });
                continue;
            }
            if length < 2 || !name.contains([':', '.', '-', '_']) && length > 15 || !name.bytes().any(|byte| byte.is_ascii_digit() || byte == b':') {
                continue;
            }
            let before = found.len();
            self.addresses_in(name, run.start, &mut found);
            if found.len() == before && length <= LONGEST_NAME {
                let in_a_link = run.start > 0 && matches!(text[run.start - 1], b'@' | b'/' | b'\\') && (text[run.start - 1] == b'@' || (run.start > 1 && matches!(text[run.start - 2], b'/' | b'\\')));
                let read = (in_a_link || is_one_number(host)) && read_by_clients(host).is_some_and(|ip| self.has(ip.into()));
                if read || self.is_written_in(host) {
                    found.push(Found { at: run.start..run.start + host.len(), says: Says::Name });
                }
            }
        }
        if !flows.is_empty() {
            found.retain(|one| !flows.iter().any(|(at, _)| one.at.start < at.end && at.start < one.at.end));
            found.extend(flows.into_iter().map(|(at, flow)| Found { at, says: Says::Flow(flow) }));
            found.sort_by_key(|one| one.at.start);
        }
        found
    }

    /// Whether a name writes a public address of ours. The private ones (the
    /// tunnel) are short numbers, which version numbers have too.
    fn is_written_in(&self, name: &str) -> bool {
        let numbers = name.bytes().filter(u8::is_ascii_digit).count();
        numbers >= 4
            && name.contains(['-', '.', '_'])
            && (name.contains('-') || name.bytes().any(|byte| byte.is_ascii_alphabetic() || byte == b'_'))
            && written_in(&name.to_ascii_lowercase()).into_iter().any(|ip| crate::run_exports::public(ip) && self.has(ip))
    }

    /// The addresses in a run of letters, digits, `.`, `:`, `-` and `_`.
    fn addresses_in(&self, name: &str, offset: usize, found: &mut Vec<Found>) {
        let bytes = name.as_bytes();
        let mut next = 0;
        while next < bytes.len() {
            let here = next;
            let byte = bytes[here];
            let starts = here == 0 || !bytes[here - 1].is_ascii_alphanumeric();
            // An IPv6 address starts a group; one behind `x:` is found at the next.
            if (starts && byte.is_ascii_hexdigit()) || (byte == b':' && (here == 0 || bytes[here - 1] != b':')) {
                if let Some((length, address)) = self.v6_at(&name[here..]) {
                    found.push(Found { at: offset + here..offset + here + length, says: Says::Address(address) });
                    next = here + length;
                    continue;
                }
            }
            if byte.is_ascii_digit() && (here == 0 || !bytes[here - 1].is_ascii_digit()) {
                let behind_a_number = here > 1 && bytes[here - 1] == b'.' && bytes[here - 2].is_ascii_digit();
                let length = bytes[here..].iter().take_while(|byte| byte.is_ascii_digit() || **byte == b'.').count();
                if !behind_a_number {
                    let four = name[here..here + length].trim_end_matches('.');
                    if let Some(address) = dotted(four).filter(|ip| self.has(IpAddr::V4(*ip))) {
                        found.push(Found { at: offset + here..offset + here + four.len(), says: Says::Address(address.into()) });
                    }
                }
                next = here + length;
                continue;
            }
            next += 1;
        }
    }

    /// The IPv6 address of ours that `text` starts with. Longest first: behind
    /// it there may be a port or a word.
    fn v6_at(&self, text: &str) -> Option<(usize, IpAddr)> {
        let run = text.bytes().take(46).take_while(|byte| byte.is_ascii_hexdigit() || matches!(byte, b':' | b'.')).count();
        if text[..run].bytes().filter(|byte| *byte == b':').count() < 2 {
            return None;
        }
        let ends = (2..=run).rev().filter(|end| *end == run || matches!(text.as_bytes()[*end], b':' | b'.'));
        ends.filter_map(|end| Some((end, text[..end].parse::<Ipv6Addr>().ok()?))).find(|(_, ip)| self.has(IpAddr::V6(*ip))).map(|(end, ip)| (end, IpAddr::V6(ip)))
    }

    /// An address next to one of ours that is none: what an account that may not
    /// know which addresses are ours is answered about instead
    /// (`credential_view::viewer_answer`). Near, so that it has the same
    /// provider and place.
    pub(crate) fn neighbour(&self, address: IpAddr) -> Option<IpAddr> {
        match address.to_canonical() {
            IpAddr::V4(ip) => (0..32).map(|bit| IpAddr::V4((u32::from(ip) ^ (1 << bit)).into())).find(|ip| !self.has(*ip)),
            IpAddr::V6(ip) => (0..128).map(|bit| IpAddr::V6((u128::from(ip) ^ (1 << bit)).into())).find(|ip| !self.has(*ip)),
        }
    }

    /// `text` with `note` in the place of every address and name of ours, and the
    /// inner id in the place of a flow's hash.
    pub(crate) fn replaced(&self, text: &str, note: &str) -> Option<String> {
        let found = self.find(text);
        if found.is_empty() {
            return None;
        }
        let mut out = String::with_capacity(text.len());
        let mut from = 0;
        for one in found {
            out.push_str(&text[from..one.at.start]);
            match &one.says {
                Says::Flow(flow) => out.push_str(&flow_ids::seal(flow)),
                _ => out.push_str(note),
            }
            from = one.at.end;
        }
        Some(out + &text[from..])
    }

    /// Overwrites them in bytes that keep their length. `packed`: also as the
    /// four or sixteen bytes a packet's header has. Says whether there were any.
    pub(crate) fn blank(&self, bytes: &mut [u8], packed: bool) -> bool {
        let found = self.find_in(bytes);
        for one in &found {
            bytes[one.at.clone()].fill(b'x');
        }
        let mut any = !found.is_empty();
        if packed {
            let mut at = 0;
            while at + 4 <= bytes.len() {
                let four = u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
                let sixteen = bytes.get(at..at + 16).filter(|_| !self.v6.is_empty()).and_then(|bytes| <[u8; 16]>::try_from(bytes).ok());
                let length = if self.v4.iter().any(|(net, bits)| (four ^ net) & mask32(*bits) == 0) {
                    4
                } else if sixteen.is_some_and(|bytes| self.lists(IpAddr::V6(bytes.into()))) {
                    16
                } else {
                    at += 1;
                    continue;
                };
                bytes[at..at + length].fill(0);
                at += length;
                any = true;
            }
        }
        any
    }

    /// Pieces of text, one of which stands in every line that says an address of
    /// ours in a way a search for words could read bit by bit. Small letters.
    pub(crate) fn pieces(&self) -> Vec<String> {
        // The field of a flow's hash, where a record stands as text.
        let mut pieces = self.domains.clone();
        pieces.push("community_id".to_string());
        for (net, bits) in &self.v4 {
            // Whole addresses for a small network, the first numbers of larger ones.
            let (numbers, step) = match bits {
                24..=32 => (4, 1),
                16..=23 => (3, 1 << 8),
                8..=15 => (2, 1 << 16),
                _ => (1, 1 << 24),
            };
            let size = 1u64 << (32 - u32::from(*bits));
            for first in (0..size).step_by(step) {
                let octets = Ipv4Addr::from((u64::from(*net) + first) as u32).octets();
                for between in [".", "-", "_"] {
                    let text = octets[..numbers].iter().map(u8::to_string).collect::<Vec<_>>().join(between);
                    pieces.push(if numbers < 4 { text + between } else { text });
                }
                if numbers == 4 {
                    let turned: Vec<String> = octets.iter().rev().map(u8::to_string).collect();
                    pieces.extend([turned.join("-"), turned.join(".")]);
                    let one = u32::from_be_bytes(octets);
                    pieces.extend([one.to_string(), format!("0x{one:x}"), format!("0x{one:08x}")]);
                }
            }
        }
        for (net, bits) in &self.v6 {
            let groups = Ipv6Addr::from(*net).segments();
            let whole = usize::from(*bits / 16).clamp(1, 4);
            for between in [":", "-"] {
                pieces.push(groups[..whole].iter().map(|group| format!("{group:x}")).collect::<Vec<_>>().join(between) + between);
            }
        }
        pieces.sort_unstable();
        pieces.dedup();
        pieces
    }
}

#[cfg(test)]
thread_local! {
    static TEST_DOMAINS: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// For one test's thread, which ends with the test.
#[cfg(test)]
pub(crate) fn override_domains(domains: &[&str]) {
    TEST_DOMAINS.with(|slot| *slot.borrow_mut() = domains.iter().map(|name| name.to_string()).collect());
}

fn our_domains() -> Vec<String> {
    #[cfg(test)]
    return TEST_DOMAINS.with(|slot| slot.borrow().clone());
    // Asked for every answer, so the setting is read once.
    #[cfg(not(test))]
    {
        static DOMAINS: std::sync::LazyLock<Vec<String>> = std::sync::LazyLock::new(|| Own::configured().domains);
        DOMAINS.clone()
    }
}

fn mask32(bits: u8) -> u32 {
    u32::MAX.checked_shl(32 - u32::from(bits.min(32))).unwrap_or(0)
}

fn mask128(bits: u8) -> u128 {
    u128::MAX.checked_shl(128 - u32::from(bits.min(128))).unwrap_or(0)
}

fn in_a_name(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b':' | b'-' | b'_')
}

/// Four numbers with dots, and nothing else; zeros in front are read both ways.
fn dotted(text: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = text.split('.').collect();
    let four = |read: &dyn Fn(&str) -> Option<u8>| -> Option<[u8; 4]> { parts.iter().map(|part| read(part)).collect::<Option<Vec<u8>>>()?.try_into().ok() };
    four(&|part| part.parse().ok()).or_else(|| four(&in_its_base)).map(Ipv4Addr::from)
}

/// A text with its percent and `\u` codes read, up to two layers, and where
/// each byte of it stands.
fn decoded(text: &[u8]) -> (Vec<u8>, Vec<Range<usize>>) {
    let mut read = text.to_vec();
    let mut places: Vec<Range<usize>> = (0..text.len()).map(|at| at..at + 1).collect();
    for _ in 0..2 {
        let hex = |at: usize, digits: usize| -> Option<u8> {
            let code = std::str::from_utf8(read.get(at..at + digits)?).ok()?;
            u8::try_from(u32::from_str_radix(code, 16).ok()?).ok().filter(u8::is_ascii)
        };
        let (mut out, mut at_of, mut at, mut changed) = (Vec::with_capacity(read.len()), Vec::with_capacity(read.len()), 0, false);
        while at < read.len() {
            let code = match (read[at], read.get(at + 1)) {
                (b'%', _) => hex(at + 1, 2).map(|byte| (byte, 3)),
                (b'\\', Some(b'u')) => hex(at + 2, 4).map(|byte| (byte, 6)),
                (b'\\', Some(b'x')) => hex(at + 2, 2).map(|byte| (byte, 4)),
                (b'\\', Some(b'/')) => Some((b'/', 2)),
                _ => None,
            };
            let (byte, length) = code.unwrap_or((read[at], 1));
            changed |= length > 1;
            out.push(byte);
            at_of.push(places[at].start..places[at + length - 1].end);
            at += length;
        }
        (read, places) = (out, at_of);
        if !changed {
            break;
        }
    }
    (read, places)
}

/// Whether a name is one of `domains`, lies below one, or carries one inside.
pub(crate) fn names(domains: &[String], name: &str) -> bool {
    let name = format!(".{name}.");
    domains.iter().any(|own| name.contains(&format!(".{own}.")))
}

/// Endings of names that only mean something inside one network.
pub(crate) const INTERNAL: [&str; 11] = [
    ".local", ".lan", ".internal", ".localdomain", ".home.arpa", ".intranet", ".corp", ".home", ".box", ".localnet", ".private",
];
/// Names that write an address the other way round. They name nobody's server.
pub(crate) const REVERSE: [&str; 2] = [".in-addr.arpa", ".ip6.arpa"];

/// What is ours, so that it is never passed on.
pub(crate) struct Own {
    /// Our domain names, lower case.
    pub(crate) domains: Vec<String>,
    /// Whether the address list names any public address of ours.
    pub(crate) addresses_listed: bool,
}

impl Own {
    pub(crate) fn configured() -> Self {
        let env = |name: &str| std::env::var(name).ok();
        let raw = crate::trust::secret(&env, &|path| std::fs::read_to_string(path), "HONEYPOT_SELF_DOMAINS");
        let addresses_listed = crate::dashboard::self_addresses()
            .iter()
            .any(|entry| entry.split('/').next().and_then(|address| address.parse().ok()).is_some_and(crate::run_exports::public));
        // A list that cannot be read, or not completely, is a list that is not set.
        let domains = read_names(&raw.ok().flatten().unwrap_or_default()).unwrap_or_else(|unusable| {
            tracing::warn!(unusable, "HONEYPOT_SELF_DOMAINS has entries that are no domain names: no domain name is passed on");
            Vec::new()
        });
        Own { domains, addresses_listed }
    }

    pub(crate) fn name(&self, domain: &str) -> bool {
        names(&self.domains, domain)
    }

    /// Whether a service outside may be asked about this name. Not one of ours,
    /// not one that says an address of ours, not one of an internal network; and
    /// while a list is not set, nobody can say that it is not ours.
    pub(crate) fn may_ask_about(&self, name: &str) -> bool {
        let name = name.trim().trim_matches('.').to_ascii_lowercase();
        let ends = |ends: &[&str]| ends.iter().any(|end| name.ends_with(end));
        let written = written_in(&name);
        !self.domains.is_empty()
            && !self.name(&name)
            && !ends(&INTERNAL)
            && !ends(&REVERSE)
            && (written.is_empty() || (self.addresses_listed && !written.into_iter().any(is_ours)))
    }
}

/// Domain names separated by commas or whitespace, or how many entries are none:
/// one that is misspelled would match nothing and let the name through.
pub(crate) fn read_names(raw: &str) -> Result<Vec<String>, usize> {
    let label = |label: &str| !label.is_empty() && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    let is_name = |name: &String| {
        let labels: Vec<&str> = name.split('.').collect();
        labels.len() > 1 && labels.iter().all(|l| label(l)) && labels.last().is_some_and(|l| l.bytes().any(|b| b.is_ascii_alphabetic()))
    };
    let (good, bad): (Vec<String>, Vec<String>) = raw
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|entry| !entry.is_empty())
        .map(|entry| entry.trim_start_matches("*.").trim_matches('.').to_ascii_lowercase())
        .partition(is_name);
    if bad.is_empty() { Ok(good) } else { Err(bad.len()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_service_outside_is_never_asked_about_a_name_of_ours() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!("own-name-vectors.json")).unwrap();
        let list = |key: &str| vectors[key].as_array().unwrap().iter().map(|one| one.as_str().unwrap().to_string()).collect::<Vec<_>>();
        let _own = crate::dashboard::override_self_ips(&list("own_addresses").join(","));
        let own = Own { domains: list("own_domains"), addresses_listed: true };
        for case in vectors["names"].as_array().unwrap().iter().filter(|case| case["ours"] == true) {
            let name = case["name"].as_str().unwrap();
            for spelled in [name.to_string(), format!("{}.", name.to_ascii_uppercase())] {
                assert!(!own.may_ask_about(&spelled), "{spelled}");
            }
        }
        assert!(own.may_ask_about("www.unrelated-name.com"));
        for inside in ["nas.fritz.box", "db.corp", "8.8.8.8.in-addr.arpa"] {
            assert!(!own.may_ask_about(inside), "{inside}");
        }
        // Without a list of names nothing goes out; without one of addresses, no
        // name that writes an address does.
        assert!(!Own { domains: Vec::new(), addresses_listed: true }.may_ask_about("www.unrelated-name.com"));
        let unlisted = Own { domains: list("own_domains"), addresses_listed: false };
        assert!(unlisted.may_ask_about("www.unrelated-name.com"));
        assert!(!unlisted.may_ask_about("192-0-2-55.dyn.unrelated-name.com"));
    }

    fn ours() -> Ours {
        Ours::new(&["203.0.113.7", "198.51.100.32/28", "2001:db8:5::/48", "10.8.0.1"].map(String::from))
    }

    #[test]
    fn our_address_is_found_however_it_is_written() {
        let ours = ours();
        for (text, seen) in [
            ("203.0.113.7", "NOTE"),
            ("New connection: 203.0.113.7:5555 (x)", "New connection: NOTE:5555 (x)"),
            ("from 2001:db8:5::7.", "from NOTE."),
            ("http://[2001:DB8:5:0:0::7]:80/x", "http://[NOTE]:80/x"),
            ("wget http://203.0.113.7/x;wget http://203.0.113.8/y", "wget http://NOTE/x;wget http://203.0.113.8/y"),
            ("src:203.0.113.7 peer:203.0.113.7:22 abc203.0.113.7beef", "src:NOTE peer:NOTE:22 abcNOTEbeef"),
            ("x:2001:db8:5::7", "x:NOTE"),
            ("::ffff:203.0.113.7", "NOTE"),
            ("2002:cb00:7107::1", "NOTE"),
            ("198.51.100.47 198.51.100.48", "NOTE 198.51.100.48"),
            ("/sources/203%2E0%2E113%2E7?x", "/sources/NOTE?x"),
            ("/sources/2001%3Adb8%3A5%3A%3A7", "/sources/NOTE"),
            ("{\\u0022host\\u0022:\\u0022203.0.113.7\\u0022}", "{\\u0022host\\u0022:\\u0022NOTE\\u0022}"),
            ("http://3405803783/a http://0xcb007107:80/ ftp://0313.0.0161.07/", "http://NOTE/a http://NOTE:80/ ftp://NOTE/"),
            ("203-0-113-7.dyn.example.net", "NOTE"),
            ("7.113.0.203.in-addr.arpa", "NOTE"),
            ("static-203.0.113.7.example.net", "static-NOTE.example.net"),
            ("10.8.0.1", "NOTE"),
        ] {
            assert_eq!(ours.replaced(text, "NOTE").as_deref(), Some(seen), "{text}");
        }
    }

    #[test]
    fn an_address_in_one_number_needs_no_link() {
        let ours = Ours::new(&["203.0.113.7".into(), "10.8.0.2".into()]);
        for text in ["Fetches a file from 3405803783.", "ping 3405803783", "ping 0xCB007107"] {
            let clean = ours.replaced(text, "NOTE").unwrap_or_else(|| panic!("{text}"));
            assert!(clean.contains("NOTE") && !clean.contains("3405803783") && !clean.to_lowercase().contains("cb007107"), "{clean}");
            assert!(ours.pieces().iter().any(|piece| text.to_lowercase().contains(piece.as_str())), "{text} is not left out of a search");
        }
        for text in ["3405803784", "34058037830", "167772162 bytes", "at 1798761600"] {
            assert_eq!(ours.replaced(text, "NOTE"), None, "{text}");
        }
    }

    #[test]
    fn our_names_and_a_flow_s_hash_are_found_too() {
        let ours = Ours { domains: vec!["decoy.example".into()], ..ours() };
        let hash = flow_ids::hash(b"twenty bytes of hash");
        let inner = flow_ids::seal(b"twenty bytes of hash");
        for (text, seen) in [
            ("Host: www.Decoy.Example:443", "Host: NOTE:443".to_string()),
            ("a@decoy.example. and notdecoy.example", "a@NOTE. and notdecoy.example".to_string()),
            ("https://decoy.example/a", "https://NOTE/a".to_string()),
            (&format!("flv1-{hash}|203.0.113.7"), format!("flv1-{inner}|NOTE")),
            (&format!("\"{}\"", hash.replace('/', "\\/")), format!("\"{inner}\"")),
        ] {
            assert_eq!(ours.replaced(text, "NOTE"), Some(seen), "{text}");
        }
        assert_eq!(ours.replaced(&inner, "NOTE"), None);
    }

    #[test]
    fn what_only_looks_like_it_stays() {
        let ours = ours();
        for text in [
            "203.0.113.70", "1203.0.113.7", "203.0.113", "1.203.0.113.7", "203.0.113.7.1", "version 10.8.1 build 1.0.8.10", "3405803784", "12:34:56", "2026-12-01T10:00:00.000Z",
            "00:1a:2b:3c:4d:5e", "2001:db8:6::7", "::1", "gr\u{fc}n: 5 %", "", "100%", "\\", "%2", "a1b2c3d4-0000-4000-8000-0123456789ab",
        ] {
            assert_eq!(ours.replaced(text, "NOTE"), None, "{text}");
        }
        assert_eq!(Ours::default().replaced("203.0.113.7", "NOTE"), None);
    }

    #[test]
    fn a_range_goes_around_our_addresses() {
        let ours = Ours::new(&["203.0.113.7".into()]);
        let mapped = |ip: &str| ip.parse::<Ipv4Addr>().unwrap().to_ipv6_mapped();
        let left = |from: &str, to: &str| ours.left_of(mapped(from), mapped(to)).into_iter().map(|(a, b)| format!("{}-{}", a.to_canonical(), b.to_canonical())).collect::<Vec<_>>();
        assert_eq!(left("203.0.113.0", "203.0.113.255"), ["203.0.113.0-203.0.113.6", "203.0.113.8-203.0.113.255"]);
        assert_eq!(left("203.0.113.7", "203.0.113.9"), ["203.0.113.8-203.0.113.9"]);
        assert_eq!(left("203.0.113.1", "203.0.113.7"), ["203.0.113.1-203.0.113.6"]);
        assert!(left("203.0.113.7", "203.0.113.7").is_empty());
        assert_eq!(left("192.0.2.0", "192.0.2.9"), ["192.0.2.0-192.0.2.9"]);
        assert!(ours.has_network("203.0.113.7".parse().unwrap(), 32) && !ours.has_network("203.0.113.0".parse().unwrap(), 24));
    }

    #[test]
    fn packets_lose_it_in_their_header_too() {
        let mut packet = [&[0x45, 0, 192, 0, 2, 9, 203, 0, 113, 7][..], b"Host: 203.0.113.7\r\n"].concat();
        let length = packet.len();
        assert!(ours().blank(&mut packet, true));
        assert_eq!(packet.len(), length);
        assert_eq!(packet, [&[0x45, 0, 192, 0, 2, 9, 0, 0, 0, 0][..], b"Host: xxxxxxxxxxx\r\n"].concat());
        assert!(!ours().blank(&mut packet, true));
    }

    /// The text is the visitor's.
    #[test]
    fn a_long_text_is_read_in_time() {
        let ours = ours();
        let started = std::time::Instant::now();
        for piece in ["1:", "a", "1.", "%25", "203.0.113.", "-1", "f::", "1_"] {
            ours.find(&piece.repeat(200_000));
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(20), "{:?}", started.elapsed());
    }

    #[test]
    fn a_name_that_says_a_name_or_address_of_ours_is_known() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!("own-name-vectors.json")).unwrap();
        let list = |key: &str| vectors[key].as_array().unwrap().iter().map(|one| one.as_str().unwrap().to_string()).collect::<Vec<_>>();
        let _own = crate::dashboard::override_self_ips(&list("own_addresses").join(","));
        for case in vectors["names"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let ours = names(&list("own_domains"), name) || written_in(name).into_iter().any(is_ours);
            assert_eq!(ours, case["ours"], "{name}");
        }
        for case in vectors["addresses"].as_array().unwrap() {
            let address = case["address"].as_str().unwrap();
            assert_eq!(is_ours(address.parse().unwrap()), case["ours"], "{address}");
        }
    }
}
