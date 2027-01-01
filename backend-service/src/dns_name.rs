//! One reading of a recorded DNS name for the exports and the reputation
//! lookup (APIARY#4735). A name can be evidence without being something a
//! reputation source can be asked about: `_service._tcp.example.org` is a real
//! owner name and nobody's host.

use std::net::IpAddr;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Name {
    /// A host name, lower case and without the root dot.
    Host(String),
    /// A name DNS can hold that is no host name, in the same spelling, and why.
    Owner(String, &'static str),
    Address(IpAddr),
    Malformed(&'static str),
}

impl Name {
    /// The key a recorded name is compared by; none for what is no name.
    pub(crate) fn key(self) -> Option<String> {
        match self {
            Name::Host(key) | Name::Owner(key, _) => Some(key),
            Name::Address(_) | Name::Malformed(_) => None,
        }
    }
}

/// `raw` as it was recorded. One root dot belongs to a name; a second one is
/// an empty label and is not repaired.
pub(crate) fn classify(raw: &str) -> Name {
    let name = raw.trim();
    let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    if let Ok(ip) = name.parse::<IpAddr>() {
        return Name::Address(ip);
    }
    if !name.contains('.') {
        return Name::Malformed("not a full domain name");
    }
    if name.len() > 253 || name.split('.').any(|label| label.len() > 63) {
        return Name::Malformed("too long for a domain name");
    }
    if name.split('.').any(str::is_empty) {
        return Name::Malformed("a part between two dots is empty");
    }
    if !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_')) {
        return Name::Malformed("a character no domain name has");
    }
    if name.contains('_') {
        return Name::Owner(name, "a DNS record's name, not a host");
    }
    if name.split('.').any(|label| label.starts_with('-') || label.ends_with('-')) {
        return Name::Owner(name, "a part starts or ends with a hyphen");
    }
    if name.rsplit('.').next().is_some_and(|last| last.bytes().all(|b| b.is_ascii_digit())) {
        return Name::Owner(name, "ends in a number, like an address");
    }
    Name::Host(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_evidence_or_a_host_or_neither() {
        let host = |key: &str| Name::Host(key.into());
        for same in ["www.example.org", "WWW.Example.org.", " www.example.org "] {
            assert_eq!(classify(same), host("www.example.org"), "{same}");
        }
        assert_eq!(classify("xn--bcher-kva.example"), host("xn--bcher-kva.example"));
        for owner in ["_service._tcp.example.org", "-a.example.org", "1.2.3.999"] {
            assert!(matches!(classify(owner), Name::Owner(key, _) if key == owner), "{owner}");
        }
        for address in ["192.0.2.1", "192.0.2.1.", "2001:db8::1"] {
            assert!(matches!(classify(address), Name::Address(_)), "{address}");
        }
        let long = format!("{}.example.org", "a".repeat(64));
        for bad in ["", ".", "localhost", "www.example.org..", "a..example.org", "bad domain.org", "b\u{fc}cher.example", long.as_str()] {
            assert!(matches!(classify(bad), Name::Malformed(_)), "{bad}");
        }
    }
}
