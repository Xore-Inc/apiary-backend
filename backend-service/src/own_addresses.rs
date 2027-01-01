//! Our own addresses in every way they are written: inside an IPv6 address, and
//! in a name; and our domain names. What leaves this installation is asked here:
//! an export (`run_exports/handoff.rs`) and a lookup (`domain_intel.rs`).
//!
//! `apiary-analysis` asks the same before a lookup (feeds/
//! upstream-reputation-feeds.py). Both read `own-name-vectors.json`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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
        if four.iter().all(|part| part.len() > 1 && part.starts_with('0')) {
            read(four, 8).into_iter().for_each(&mut either);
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
