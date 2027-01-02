//! The flow hash (`network.community_id`) for a view-only account.
//!
//! The hash is made of the addresses and ports of both sides, so it says which
//! addresses they were. A viewer reads an inner id in its place, the same one
//! wherever the flow stands, and a question with an inner id is asked with the
//! hash (`credential_view::viewer_answer`): links between records go on working.
//! An inner id is the hash, encrypted under a key of this installation.

use std::ops::Range;
use std::sync::OnceLock;

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use aws_lc_rs::{digest, hmac};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;

const VERSION: &[u8] = b"1:";
/// Twenty bytes as base64.
const CODED: usize = 28;
pub(crate) const INNER: &str = "flow-";
/// Nonce, hash and tag as base64url.
const INNER_CODED: usize = 64;

pub(crate) type Flow = [u8; 20];

struct Keys {
    seal: LessSafeKey,
    nonce: hmac::Key,
}

static KEYS: OnceLock<Keys> = OnceLock::new();

/// Derives the key from a secret every instance of this service has, so that a
/// link one of them wrote opens on the other. The first call counts; without
/// one the key is random and lives as long as the process.
pub(crate) fn install(secret: &str) {
    KEYS.get_or_init(|| keys(secret.as_bytes()));
}

fn keys(secret: &[u8]) -> Keys {
    let root = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let of = |what: &[u8]| hmac::sign(&root, what);
    let seal = UnboundKey::new(&AES_256_GCM, of(b"view-only flow id: key").as_ref()).expect("32 bytes are a key");
    Keys { seal: LessSafeKey::new(seal), nonce: hmac::Key::new(hmac::HMAC_SHA256, of(b"view-only flow id: nonce").as_ref()) }
}

fn current() -> &'static Keys {
    KEYS.get_or_init(|| keys(&rand::random::<[u8; digest::SHA256_OUTPUT_LEN]>()))
}

/// The inner id of a flow. One flow has one: the nonce is made of the hash.
pub(crate) fn seal(flow: &Flow) -> String {
    let keys = current();
    let mut nonce = [0; 12];
    nonce.copy_from_slice(&hmac::sign(&keys.nonce, flow).as_ref()[..12]);
    let mut sealed = flow.to_vec();
    keys.seal.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut sealed).expect("twenty bytes are sealed");
    format!("{INNER}{}", URL_SAFE_NO_PAD.encode([&nonce[..], &sealed].concat()))
}

fn open(inner: &[u8]) -> Option<Flow> {
    let bytes = URL_SAFE_NO_PAD.decode(inner.strip_prefix(INNER.as_bytes())?).ok()?;
    let (nonce, sealed) = bytes.split_at_checked(12)?;
    let mut sealed = sealed.to_vec();
    let flow: &[u8] = current().seal.open_in_place(Nonce::try_assume_unique_for_key(nonce).ok()?, Aad::empty(), &mut sealed).ok()?;
    flow.try_into().ok()
}

/// The hash as the sensors write it.
pub(crate) fn hash(flow: &Flow) -> String {
    format!("1:{}", STANDARD.encode(flow))
}

/// Every hash in a text.
pub(crate) fn hashes(text: &[u8]) -> Vec<(Range<usize>, Flow)> {
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(next) = text[at..].windows(2).position(|two| two == VERSION) {
        let from = at + next;
        at = from + 1;
        let alone = from == 0 || !text[from - 1].is_ascii_alphanumeric();
        let to = from + VERSION.len() + CODED;
        let flow = text.get(from + VERSION.len()..to).filter(|_| alone).and_then(|coded| STANDARD.decode(coded).ok()).and_then(|bytes| Flow::try_from(bytes).ok());
        if let Some(flow) = flow {
            found.push((from..to, flow));
            at = to;
        }
    }
    found
}

pub(crate) fn is_hash(text: &str) -> bool {
    let text = text.trim_matches('"');
    hashes(text.as_bytes()).first().is_some_and(|(at, _)| *at == (0..text.len()))
}

/// Every inner id of ours in a text.
pub(crate) fn inner_ids(text: &str) -> Vec<(Range<usize>, Flow)> {
    text.match_indices(INNER)
        .filter_map(|(from, _)| {
            let to = from + INNER.len() + INNER_CODED;
            Some((from..to, open(text.as_bytes().get(from..to)?)?))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_inner_id_stands_for_one_hash_and_opens_only_here() {
        let flow: Flow = *b"twenty bytes of hash";
        let (hash, inner) = (hash(&flow), seal(&flow));
        assert_eq!(hash.len(), VERSION.len() + CODED);
        assert_eq!(inner.len(), INNER.len() + INNER_CODED);
        assert_eq!(inner, seal(&flow));
        assert_eq!(hashes(format!("flv1-{hash}, {hash}").as_bytes()).iter().map(|(_, found)| *found).collect::<Vec<_>>(), [flow, flow]);
        assert_eq!(inner_ids(&format!("/connections/{inner}?x")), [(13..13 + inner.len(), flow)]);
        assert!(inner_ids(&inner.replace(&inner[10..14], "AAAA")).is_empty());
        for text in ["1:", "1:abc=", "21:dHdlbnR5IGJ5dGVzIG9mIGhhc2g=", "flow-", "11:22:33"] {
            assert!(hashes(text.as_bytes()).is_empty() && inner_ids(text).is_empty(), "{text}");
        }
    }
}
