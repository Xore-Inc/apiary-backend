//! One reading of a recorded DNS name for the exports and the reputation
//! lookup (APIARY#4735). A name can be evidence without being something a
//! reputation source can be asked about: `_service._tcp.example.org` is a real
//! owner name and nobody's host. A name written outside ASCII is compared by
//! its `xn--` form (UTS #46) and is not asked about: what may leave this
//! service stays as it was. The cases all three readers run are in
//! `dns-name-vectors.json`.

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
    if name.is_ascii() {
        return ascii(name);
    }
    // The mapping of UTS #46 drops what cannot be seen and folds look-alike
    // letters into ASCII ones. Either would pass a recorded name off as another.
    if name.chars().any(|c| c.is_control() || c.is_whitespace() || crate::report_pdf::unseen(c)) {
        return Name::Malformed("a character no domain name has");
    }
    match idna::domain_to_ascii(name) {
        Ok(mapped) if mapped.split('.').any(|label| label.starts_with("xn--")) => match ascii(&mapped) {
            Name::Host(key) => Name::Owner(key, "written outside ASCII: compared as its xn-- form, not looked up"),
            other => other,
        },
        _ => Name::Malformed("a character no domain name has"),
    }
}

fn ascii(name: &str) -> Name {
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
pub(crate) mod tests {
    use super::*;

    /// The cases the exports, the lookup and the dashboard's contract share.
    pub(crate) fn vectors() -> Vec<serde_json::Value> {
        let file: serde_json::Value = serde_json::from_str(include_str!("dns-name-vectors.json")).expect("the shared cases parse");
        file["names"].as_array().expect("a list of cases").clone()
    }

    #[test]
    fn every_shared_case_is_classified_as_it_says() {
        for case in vectors() {
            let input = case["input"].as_str().unwrap();
            let (kind, key, reason) = match classify(input) {
                Name::Host(key) => ("host", Some(key), None),
                Name::Owner(key, reason) => ("dns_name", Some(key), Some(reason)),
                Name::Address(_) => ("address", None, Some("an address, not a domain name")),
                Name::Malformed(reason) => ("malformed", None, Some(reason)),
            };
            assert_eq!(kind, case["kind"].as_str().unwrap(), "{input:?}");
            assert_eq!(key.as_deref(), case["key"].as_str(), "{input:?}");
            assert_eq!(reason, case["reason"].as_str(), "{input:?}");
        }
    }
}
