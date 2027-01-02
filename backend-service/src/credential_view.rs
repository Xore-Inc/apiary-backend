//! Viewers get usernames, never passwords (#3976).
//!
//! Xore's decision of 2026-11-27: a viewer gets analytics only. Credentials
//! and bait, credential pairs, raw EML, artifacts, config history, dead
//! letters and problem reports are admin-only. The whole admin-only routes
//! are refused in `trust::admin_read_refusal`; this module covers the rest,
//! the reads a viewer keeps (events, sessions, identities, IOCs, campaigns,
//! search, exports, the live feed) that carry a captured password or a
//! username/password pair somewhere inside them.
//!
//! Two layers, both applied only to a verified non-administrator under
//! `ACTOR_ASSERTION_MODE=enforce` (and to a share-link open, which has no
//! operator behind it):
//!
//! 1. **At the source.** The request runs inside [`scope`], and
//!    `secrets_boundary::scrub_event`/`scrub_source` -- the one choke point
//!    every event read already goes through -- then strip the secret half of
//!    every sensor's document, not just the two decoys #3213 covers. That is
//!    what keeps derived text right: event summaries ("ssh login: root / "),
//!    session tallies, the CSV export's password column.
//! 2. **On the way out.** [`redact_response`] walks every JSON response (and
//!    every Server-Sent Event of the live feed) and removes what is left:
//!    password-named fields at any depth, credential/password indicator
//!    entries, the password half of `user / pass` pairs in credential lists,
//!    and cowrie's `login attempt [user/pass]` message. A read added later
//!    that forgets layer 1 still cannot hand a viewer a password field.
//!
//! Canarytokens are an administrator's read. A viewer's copy of a firing says
//! that a decoy was hit, when and from where, and nothing of the token
//! ([`strip_canary_ids`]).
//!
//! What stays: usernames (`username`, `canonical_user`, username indicators,
//! the account half of a pair), and what an attacker typed: a command, an
//! address, a request line. Of those only the password in an address goes, or
//! one handed over as `-u name:password` or `password=` ([`typed_password`],
//! Xore, 2026-12-28), also in a recording (`replay`). A password typed as a
//! plain word (`passwd` asks, `echo hunter2`) cannot be told from any other.

use std::future::Future;
use std::ops::Range;
use std::sync::Arc;

use axum::{
    body::{Body, Bytes},
    extract::Request,
    middleware::Next,
    http::{header, HeaderValue, Uri},
    response::{IntoResponse, Response},
};
use futures::StreamExt;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

use crate::flow_ids::{self, Flow};
use crate::own_addresses::{Ours, Says};
use crate::{canary_values, packed_files, trust::percent_decode, typed_password, viewer_rule, AppState};
use crate::secrets_boundary::REDACT_MARKER;

tokio::task_local! {
    static ACCOUNTS_ONLY: bool;
}

/// Whether the current request may see usernames only (a viewer).
/// Outside a request scope (worker loops, background tasks) this is false:
/// they compute and store data, they do not show it to anyone.
pub fn accounts_only() -> bool {
    ACCOUNTS_ONLY.try_with(|on| *on).unwrap_or(false)
}

/// Runs `future` (a request's handler) with [`accounts_only`] set to `on`.
pub async fn scope<F: Future>(on: bool, future: F) -> F::Output {
    ACCOUNTS_ONLY.scope(on, future).await
}

/// The most response bytes redacted in one piece. A JSON response above it is
/// refused to a viewer rather than passed through unredacted.
const MAX_REDACT_BYTES: usize = 64 << 20;

/// A packed file takes the time of a long answer, however short it is.
const PACKED_IS_LONG: usize = 1 << 20;

/// What a viewer reads instead of a server error's own text.
const UPSTREAM_ERROR: &str = "the backend could not answer this read; the details are in its log";

/// Keys whose value is a credential pair list: their `user / pass` strings
/// keep the account and lose the secret.
pub(crate) const PAIR_LIST_KEYS: &[&str] = &["credentials", "creds", "cred_pairs", "credential_pairs"];

/// Indicator kinds that are a secret, the same two `entity_details` marks
/// `secret: true`.
pub(crate) const SECRET_KINDS: &[&str] = &["credential", "password"];

pub use crate::viewer_rule::is_secret_key;
pub(crate) use crate::viewer_rule::{is_access_name, words};

/// Whether a viewer is not shown the values under a name, wherever a list or a
/// search is built over it.
pub(crate) fn is_hidden_name(name: &str) -> bool {
    viewer_rule::by_name(name).is_some()
}

const MESSAGE_NOTE: &str = "[message of ";

/// The sizes a record states beside its `content`, as the sensor wrote it: how
/// it is coded, how many bytes are kept, whether that is all, and how many
/// arrived.
#[derive(Clone, Copy, Default)]
struct Sizes {
    base64: bool,
    escaped: bool,
    kept: Option<u64>,
    cut: bool,
    arrived: Option<u64>,
}

impl Sizes {
    /// From the object the message stands in, no other.
    fn beside(record: &Map<String, Value>) -> Sizes {
        let number = |name: &str| record.get(name).and_then(Value::as_u64);
        let coding = record.get("content_encoding").and_then(Value::as_str);
        Sizes {
            base64: coding == Some("base64"),
            escaped: coding == Some("escaped"),
            kept: number("content_bytes"),
            cut: record.get("content_cut") == Some(&Value::Bool(true)),
            arrived: number("content_original_bytes").or_else(|| number("size")),
        }
    }
}

/// What a viewer reads of a message: that there is one and how long it is.
fn message_note(text: &str, sizes: Sizes) -> String {
    let stored = text.len() as u64;
    let (kept, as_stored) = if sizes.base64 {
        let padding = text.bytes().rev().take_while(|byte| *byte == b'=').count().min(2) as u64;
        ((stored / 4 * 3).saturating_sub(padding), false)
    } else if sizes.escaped {
        // Displayed, `\\t` is two characters; only the sensor knows what it was.
        sizes.kept.map_or((stored, true), |kept| (kept, false))
    } else {
        (stored, false)
    };
    let form = if as_stored { " in its stored form" } else { "" };
    if !sizes.cut {
        return format!("{MESSAGE_NOTE}{kept} bytes{form}, administrators only]");
    }
    match sizes.arrived.filter(|arrived| *arrived > kept || as_stored) {
        Some(arrived) => format!("{MESSAGE_NOTE}{arrived} bytes, the first {kept}{form} kept, administrators only]"),
        None => format!("{MESSAGE_NOTE}more than the {kept} bytes{form} kept, administrators only]"),
    }
}

/// The note in the place of a text that is, or can be, a message.
pub(crate) fn note_message(text: &mut String, base64: bool) {
    if !text.is_empty() && !text.starts_with(MESSAGE_NOTE) {
        *text = message_note(text, Sizes { base64, ..Sizes::default() });
    }
}

/// Takes from one sensor record, in place, what only an administrator reads
/// besides passwords: captured access values (#90) and the text of messages. The
/// field stays, with a note that there is something. Only for sensors'
/// records: the answers' own `content` or `token` fields are not touched.
pub(crate) fn hide_record_values(record: &mut Value) {
    let web = record["sensor"].as_str().is_some_and(|sensor| crate::sensor_catalog::web_sensors().iter().any(|one| one == sensor));
    hide_values(record, web);
}

fn hide_values(record: &mut Value, web: bool) {
    match record {
        Value::Object(map) => {
            let sizes = Sizes::beside(map);
            let pair = viewer_rule::withheld_pair(map);
            // `data` holds protocol bytes in most records; for HL7 it is the message.
            let hl7 = map.get("proto").and_then(Value::as_str) == Some("hl7");
            // A canarytoken firing's token is taken out with its links (`strip_canary_ids`),
            // which needs it to still be there.
            let firing = is_canary_fire(map);
            for (key, child) in map.iter_mut() {
                let message = viewer_rule::is_message_of(key, web) || (hl7 && key == "data");
                match child {
                    Value::String(text) if message => {
                        if !text.is_empty() && !text.starts_with(MESSAGE_NOTE) {
                            // The sizes are those of `content`.
                            let sizes = if key.eq_ignore_ascii_case("content") { sizes } else { Sizes::default() };
                            *text = message_note(text, sizes);
                        }
                    }
                    _ if (pair && key == "value") || (is_access_name(key) && !(firing && CANARY_ID_KEYS.contains(&key.as_str()))) => {
                        viewer_rule::hide(child);
                    }
                    _ => hide_values(child, web),
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|item| hide_values(item, web)),
        _ => {}
    }
}

/// The fields of a canarytoken firing that name the token itself.
pub(crate) const CANARY_ID_KEYS: &[&str] = &["token", "manage_url", "manageUrl", "tokenId", "token_url"];

/// A token id shorter than this is not looked for in other text: upstream's
/// are 25 characters, and a short word would blank unrelated text.
pub(crate) const CANARY_ID_MIN_LEN: usize = 16;

/// Whether an object is a canarytoken firing: the adapter's record
/// (`honeypot.*`), which names its sensor and always carries `token_type`.
fn is_canary_fire(map: &Map<String, Value>) -> bool {
    map.get("sensor").and_then(Value::as_str) == Some("canarytokens")
        || (map.contains_key("token_type") && (map.contains_key("manage_url") || map.contains_key("public_domain")))
}

/// What a viewer reads of a firing's record: that something was hit, when, and
/// from where. Not the token, its type, its note, its names or its links.
pub(crate) const FIRING_KEYS: &[&str] = &["sensor", "src_ip", "src_port", "timestamp"];

/// A firing's one-line text as a viewer reads it (it names the note).
pub(crate) const FIRING_TEXT: &str = "token fired";

/// Cuts a firing down to [`FIRING_KEYS`], and takes the token's id out of what
/// stays. A row about a firing (no record of its own) keeps its columns.
fn strip_canary_ids(map: &mut Map<String, Value>) {
    let ids = canary_ids(map);
    if map.contains_key("token") || map.contains_key("token_type") {
        map.retain(|key, _| FIRING_KEYS.contains(&key.as_str()));
    } else {
        map.retain(|key, _| !CANARY_ID_KEYS.contains(&key.as_str()));
        for key in ["detail", "headline"] {
            if let Some(Value::String(text)) = map.get_mut(key) {
                if !text.is_empty() {
                    *text = FIRING_TEXT.to_string();
                }
            }
        }
    }
    blank_ids(map, &ids);
}

fn canary_ids(fire: &Map<String, Value>) -> Vec<String> {
    ["token", "tokenId"]
        .iter()
        .filter_map(|key| fire.get(*key).and_then(Value::as_str))
        .filter(|id| id.len() >= CANARY_ID_MIN_LEN)
        .map(str::to_ascii_lowercase)
        .collect()
}

fn blank_ids(map: &mut Map<String, Value>, ids: &[String]) {
    for id in ids {
        for value in map.values_mut() {
            blank_text(value, id);
        }
    }
}

/// Replaces `id` (lower case) in every string and key below `value`, whatever
/// case it is written in there (a resolver may ask in mixed case).
fn blank_text(value: &mut Value, id: &str) {
    match value {
        Value::String(text) => {
            if let Some(clean) = without_id(text, id) {
                *text = clean;
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|item| blank_text(item, id)),
        Value::Object(map) => {
            let named: Vec<String> = map.keys().filter(|key| without_id(key, id).is_some()).cloned().collect();
            for key in named {
                if let (Some(value), Some(clean)) = (map.remove(&key), without_id(&key, id)) {
                    map.insert(clean, value);
                }
            }
            map.values_mut().for_each(|value| blank_text(value, id));
        }
        _ => {}
    }
}

fn without_id(text: &str, id: &str) -> Option<String> {
    // ASCII lower-casing keeps every byte offset.
    let lower = text.to_ascii_lowercase();
    let mut out = String::new();
    let mut from = 0;
    while let Some(at) = lower[from..].find(id) {
        out.push_str(&text[from..from + at]);
        out.push_str(REDACT_MARKER);
        from += at + id.len();
    }
    (from > 0).then(|| out + &text[from..])
}

/// Whether an object is a stored event as a whole (`_source`), wherever in an
/// answer it stands.
fn is_stored_event(map: &Map<String, Value>) -> bool {
    let has = |key: &str| map.get(key).is_some_and(Value::is_object);
    has("honeypot") || (map.contains_key("@timestamp") && has("event"))
}

/// A stored event as a viewer reads it. The decoys' requests lose their
/// credentials (`secrets_boundary::scrub_record`), and a password field says
/// that it is hidden: a raw record with a field missing would read as if the
/// sensor had recorded none.
///
/// This runs on the way out, on every answer, so a route that returns stored
/// documents has nothing to remember.
fn redact_stored_event(map: &mut Map<String, Value>) {
    crate::secrets_boundary::scrub_record(map);
    map.values_mut().for_each(mark_passwords);
    for record in ["honeypot", "zeek"] {
        if let Some(record) = map.get_mut(record) {
            hide_record_values(record);
        }
    }
}

fn mark_passwords(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, child) in map.iter_mut() {
                if is_secret_key(key) {
                    if !child.is_null() {
                        *child = Value::String(REDACT_MARKER.to_string());
                    }
                } else {
                    mark_passwords(child);
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(mark_passwords),
        _ => {}
    }
}

/// Whether a viewer would read less of this than an administrator, for a file
/// that is written once and cannot be redacted afterwards. Asks the value as it
/// is, so it holds for a read that is not made for a viewer.
pub(crate) fn tells_a_password(value: &Value) -> bool {
    let typed = |text: &str| typed_password::without(text).is_some() || redact_login_message(text).is_some();
    match value {
        Value::String(text) => typed(text),
        Value::Array(items) => items.iter().any(tells_a_password),
        Value::Object(map) => map.iter().any(|(key, value)| {
            let named = is_secret_key(key) || is_access_name(key);
            (named && value.as_str().is_some_and(|text| !text.is_empty())) || typed(key) || tells_a_password(value)
        }),
        _ => false,
    }
}

/// Strips every password from a JSON value, in place (layer 2 above).
pub fn strip_secrets(value: &mut Value) {
    match value {
        Value::Object(map) => strip_object(map),
        Value::Array(items) => {
            items.retain(|item| !is_secret_indicator(item));
            for item in items.iter_mut() {
                strip_secrets(item);
            }
        }
        Value::String(text) => {
            if let Some(clean) = redact_login_message(text) {
                *text = clean;
            }
            if let Some(clean) = typed_password::without(text) {
                *text = clean;
            }
        }
        _ => {}
    }
}

/// Fields that hold a packet or a request as base64.
pub(crate) fn is_coded_name(key: &str) -> bool {
    matches!(key, "payload" | "packet" | "http_request_body" | "http_response_body" | "content" | "data" | "body") || key.ends_with("_b64")
}

/// Where a digest stands beside the text it was made of, a password in that
/// text could be tried against it.
fn strip_digests(map: &mut Map<String, Value>) {
    let digests: Vec<String> = map
        .values()
        .filter_map(Value::as_str)
        .filter(|text| typed_password::without(text).is_some())
        .map(|text| Sha256::digest(text.as_bytes()).iter().map(|byte| format!("{byte:02x}")).collect())
        .collect();
    if digests.is_empty() {
        return;
    }
    for value in map.values_mut() {
        if value.as_str().is_some_and(|text| digests.iter().any(|digest| text.eq_ignore_ascii_case(digest))) {
            *value = Value::String(REDACT_MARKER.to_string());
        }
    }
}

fn strip_object(map: &mut Map<String, Value>) {
    if is_stored_event(map) {
        redact_stored_event(map);
        let mut event = Value::Object(std::mem::take(map));
        viewer_rule::withhold_captured(&mut event, &crate::sensor_catalog::current_message_ports());
        if let Value::Object(event) = event {
            *map = event;
        }
    }
    // A whole document: the ingest pipeline copies the requested address and
    // host name next to the record, and they contain the id too.
    if let Some(fire) = map.get("honeypot").and_then(Value::as_object).filter(|record| is_canary_fire(record)) {
        let ids = canary_ids(fire);
        blank_ids(map, &ids);
    }
    if is_canary_fire(map) {
        strip_canary_ids(map);
    }
    map.retain(|key, value| {
        if is_secret_key(key) {
            // A password field goes; a blank string would still read as "this
            // event had an empty password", which is a claim about the data.
            // The marker is none.
            return value.as_str() == Some(REDACT_MARKER);
        }
        // `kinds: {credential: [...], password: [...]}` (the IOC catalog).
        if SECRET_KINDS.contains(&key.to_ascii_lowercase().as_str()) && (value.is_array() || value.is_object()) {
            return false;
        }
        true
    });
    strip_digests(map);
    for (key, value) in map.iter_mut() {
        if PAIR_LIST_KEYS.contains(&key.to_ascii_lowercase().as_str()) {
            redact_pair_list(value);
        }
        if let Value::String(text) = value {
            if is_coded_name(key) {
                if let Some(clean) = typed_password::without_in_base64(text) {
                    *text = clean;
                }
            }
        }
        strip_secrets(value);
    }
    // A name in an answer can be what somebody typed: counts by address.
    viewer_rule::rename(map, typed_password::without);
}

/// An indicator object for a secret kind (`{kind: "credential", value:
/// "root:toor"}`, a related-group `{kind: "password", items: [...]}`).
fn is_secret_indicator(item: &Value) -> bool {
    let Some(map) = item.as_object() else {
        return false;
    };
    ["kind", "type"].iter().any(|field| {
        map.get(*field)
            .and_then(Value::as_str)
            .is_some_and(|kind| SECRET_KINDS.contains(&kind.to_ascii_lowercase().as_str()))
    })
}

/// `["root / toor", "root / 1234", "admin"]` -> `["root / [redacted]", "admin"]`:
/// the account half stays, duplicates left by the cut are dropped. A count
/// (`creds: 12` on a campaign) is left alone.
fn redact_pair_list(value: &mut Value) {
    match value {
        Value::String(text) => {
            if let Some(clean) = redact_pair(text) {
                *text = clean;
            }
        }
        Value::Array(items) => {
            let mut seen = std::collections::HashSet::new();
            items.retain_mut(|item| {
                if let Value::String(text) = item {
                    if let Some(clean) = redact_pair(text) {
                        *text = clean;
                    }
                    return seen.insert(text.clone());
                }
                true
            });
        }
        _ => {}
    }
}

fn redact_pair(text: &str) -> Option<String> {
    let (user, pass) = text.split_once(" / ")?;
    (pass != REDACT_MARKER).then(|| format!("{user} / {REDACT_MARKER}"))
}

/// cowrie's own `message`: `login attempt [root/toor] failed` keeps the
/// account. cowrie writes `[%s/%s]`, so everything after the first `/` up to
/// the closing `] ` is the password (an account with a `/` in it over-redacts,
/// never leaks).
pub fn redact_login_message(text: &str) -> Option<String> {
    const OPEN: &str = "login attempt [";
    let start = text.find(OPEN)? + OPEN.len();
    let rest = &text[start..];
    let close = rest.rfind("] ")?;
    let inner = &rest[..close];
    let (user, pass) = inner.split_once('/')?;
    if pass == REDACT_MARKER {
        return None;
    }
    Some(format!("{}{user}/{REDACT_MARKER}{}", &text[..start], &rest[close..]))
}

/// Runs a request whose answer is read without credentials and without
/// canarytokens: the handler knows ([`accounts_only`]), its searches match
/// whole words and values only (`viewer_search`) and its answer is redacted.
///
/// An address of ours in the question is taken for its neighbour, which is none
/// ([`Asked::of`]): the answer is the one for any address we know nothing of,
/// and does not say that it is ours. A link with a flow's inner id asks for the
/// flow (`flow_ids`).
pub async fn viewer_answer(state: &AppState, request: Request, next: Next) -> Response {
    if let Some(token) = &state.trust.bff {
        flow_ids::install(&token.current);
    }
    let ours = Ours::configured();
    let Some((asked, target)) = Asked::of(request.uri(), &ours) else {
        return answer_to_viewer(state, request, |request| next.run(request)).await;
    };
    // A new request: the address may be one of the route's parameters, and
    // those are read when a route is found.
    let (parts, body) = request.into_parts();
    let mut instead = Request::new(body);
    *instead.method_mut() = parts.method;
    *instead.uri_mut() = target;
    *instead.headers_mut() = parts.headers;
    fn keep<T: Clone + Send + Sync + 'static>(from: &axum::http::Extensions, to: &mut axum::http::Extensions) {
        from.get::<T>().cloned().map(|one| to.insert(one));
    }
    keep::<crate::trust::VerifiedActor>(&parts.extensions, instead.extensions_mut());
    keep::<crate::trust::ActorBinding>(&parts.extensions, instead.extensions_mut());
    keep::<crate::trust::DevRequest>(&parts.extensions, instead.extensions_mut());
    keep::<crate::service_identity::ServiceIdentity>(&parts.extensions, instead.extensions_mut());
    let routes: axum::Router = crate::api_router().with_state(state.clone()).into();
    ASKED.scope(Arc::new(asked), answer_to_viewer(state, instead, |request| async { routes.oneshot(request).await.unwrap_or_else(|never| match never {}) })).await
}

tokio::task_local! {
    static ASKED: Arc<Asked>;
}

/// What a request names of ours, and what was asked instead.
#[derive(Debug, Default)]
struct Asked(Vec<(Instead, String)>);

#[derive(Debug)]
enum Instead {
    Address(Ours),
    Text(String),
}

impl Asked {
    /// None when it names nothing of ours.
    fn of(uri: &Uri, ours: &Ours) -> Option<(Asked, Uri)> {
        let target = uri.path_and_query()?.as_str();
        let mut found: Vec<(Range<usize>, Result<Flow, Says>)> = flow_ids::inner_ids(target).into_iter().map(|(at, flow)| (at, Ok(flow))).collect();
        found.extend(ours.find(target).into_iter().map(|one| (one.at, Err(one.says))));
        if found.is_empty() {
            return None;
        }
        found.sort_by_key(|(at, _)| at.start);
        let coded = |hash: String| hash.replace('+', "%2B").replace('/', "%2F").replace('=', "%3D").replace(':', "%3A");
        let (mut asked, mut instead, mut from) = (Asked::default(), String::with_capacity(target.len()), 0);
        for (number, (at, what)) in found.into_iter().enumerate() {
            if at.start < from {
                continue;
            }
            let before = &target[from..at.start];
            instead.push_str(before);
            from = at.end;
            let typed = percent_decode(&target[at.clone()]);
            match what {
                // The link we wrote ourselves. In a search text the hash needs
                // its quotes.
                Ok(flow) => {
                    let alone = ["/", "%22", "\""].iter().any(|end| before.ends_with(end)) || ["community_id=", "id="].iter().any(|end| before.ends_with(end));
                    let quote = if alone { "" } else { "%22" };
                    instead.push_str(&format!("{quote}{}{quote}", coded(flow_ids::hash(&flow))));
                }
                // A hash somebody made of two addresses would say that one of
                // them is ours: no flow has this one.
                Err(Says::Flow(_)) => {
                    let nobodys = rand::random();
                    instead.push_str(&coded(flow_ids::hash(&nobodys)));
                    asked.0.push((Instead::Text(flow_ids::seal(&nobodys)), typed));
                }
                Err(Says::Address(address)) if ours.neighbour(address).is_some() => {
                    let neighbour = ours.neighbour(address).unwrap_or(address).to_string();
                    instead.push_str(&neighbour);
                    asked.0.push((Instead::Address(Ours::new(&[neighbour])), typed));
                }
                Err(_) => {
                    let name = format!("q{number}.unknown.invalid");
                    instead.push_str(&name);
                    asked.0.push((Instead::Text(name), typed));
                }
            }
        }
        instead.push_str(&target[from..]);
        Some((asked, Uri::builder().path_and_query(instead).build().ok()?))
    }

    /// Puts what was asked back into the answer.
    fn restore(&self, text: &str) -> Option<String> {
        self.0.iter().fold(None, |restored: Option<String>, (instead, asked)| {
            let text = restored.as_deref().unwrap_or(text);
            let now = match instead {
                Instead::Address(address) => address.replaced(text, asked),
                Instead::Text(name) => text.contains(name.as_str()).then(|| text.replace(name.as_str(), asked)),
            };
            now.or(restored)
        })
    }

    fn restore_value(&self, value: &mut Value) {
        match value {
            Value::String(text) => {
                if let Some(clean) = self.restore(text) {
                    *text = clean;
                }
            }
            Value::Array(items) => items.iter_mut().for_each(|item| self.restore_value(item)),
            Value::Object(map) => {
                map.values_mut().for_each(|child| self.restore_value(child));
                viewer_rule::rename(map, |name| self.restore(name));
            }
            _ => {}
        }
    }
}

/// What one answer is read with. Taken from the request once: a long answer is
/// read on another thread, a stream after the request.
#[derive(Clone, Default)]
struct Reading {
    canary: Option<canary_values::Request>,
    ours: Arc<Ours>,
    asked: Arc<Asked>,
}

impl Reading {
    fn of_this_request() -> Reading {
        Reading { canary: canary_values::request(), ours: Arc::new(Ours::configured()), asked: ASKED.try_with(Arc::clone).unwrap_or_default() }
    }

    fn value(&self, value: &mut Value) {
        strip_secrets(value);
        if let Some(own) = &self.canary {
            own.hidden.blank_value(value, &own.asked);
        }
        viewer_rule::hide_ours(value, &self.ours);
        if !self.asked.0.is_empty() {
            self.asked.restore_value(value);
        }
    }

    /// Whether a viewer would not read these bytes as they are.
    fn changes(&self, bytes: &[u8]) -> bool {
        let mut read = bytes.to_vec();
        if let Some(own) = &self.canary {
            own.hidden.blank_bytes(&mut read, &own.asked);
        }
        self.ours.blank(&mut read, false) || read != bytes || std::str::from_utf8(bytes).is_ok_and(|text| typed_password::without(text).is_some())
    }

    fn text(&self, text: &str) -> Option<String> {
        let hidden = self.ours.replaced(text, viewer_rule::OURS);
        self.asked.restore(hidden.as_deref().unwrap_or(text)).or(hidden)
    }
}

async fn answer_to_viewer<F: Future<Output = Response>>(state: &AppState, request: Request, run: impl FnOnce(Request) -> F) -> Response {
    let hidden = match canary_values::current(state).await {
        Ok(hidden) => hidden,
        Err(error) => {
            tracing::warn!(%error, "credential view: the canarytoken records could not be read");
            return (axum::http::StatusCode::BAD_GATEWAY, UPSTREAM_ERROR).into_response();
        }
    };
    let asked = canary_values::Asked::new(&percent_decode(&request.uri().to_string().replace('+', " ")));
    let account = request.extensions().get::<crate::trust::VerifiedActor>().map_or("", |actor| actor.subject.as_str()).into();
    let own = canary_values::Request { hidden, asked: asked.into(), account, reason: Default::default() };
    let reason = own.reason.clone();
    let answer = canary_values::scope(own, async { redact_response(scope(true, run(request)).await).await }).await;
    match reason.get() {
        Some(reason) if answer.status().is_server_error() => (axum::http::StatusCode::SERVICE_UNAVAILABLE, *reason).into_response(),
        _ => answer,
    }
}

/// Layer 2 for a whole response: JSON bodies are parsed, stripped and
/// re-serialized; a Server-Sent Events stream is redacted event by event as
/// it is sent. Anything else (CSV, PDF, binary) is built from layer-1 data;
/// text and plain bytes among it lose the canarytoken names all the same.
pub async fn redact_response(mut response: Response) -> Response {
    let reading = Reading::of_this_request();
    for value in response.headers_mut().values_mut() {
        if let Some(clean) = value.to_str().ok().and_then(|text| reading.text(text)).and_then(|clean| HeaderValue::from_str(&clean).ok()) {
            *value = clean;
        }
    }
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    if content_type.starts_with("text/event-stream") {
        let (parts, body) = response.into_parts();
        let stream = body.into_data_stream().then(move |chunk| {
            let reading = reading.clone();
            async move {
                let bytes = chunk.map_err(anyhow::Error::from)?;
                canary_values::aside(reading.canary.clone().as_ref(), bytes.len(), move || map_sse_data(&bytes, |value| reading.value(value))).await
            }
        });
        return Response::from_parts(parts, Body::from_stream(stream));
    }
    if response.status().is_server_error() && !content_type.starts_with("application/json") {
        // A 502's text can quote what Elasticsearch answered (#4192), and an
        // answer is documents. A viewer gets the status without the quote.
        let (mut parts, _) = response.into_parts();
        parts.headers.remove(header::CONTENT_LENGTH);
        parts.headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
        return Response::from_parts(parts, Body::from(UPSTREAM_ERROR));
    }
    let json = content_type.starts_with("application/json");
    if !json && (sent_as_it_is(&content_type) || (reading.canary.is_none() && !is_read_as_text(&content_type))) {
        return response;
    }
    if !json && !is_read_as_text(&content_type) {
        tracing::warn!(%content_type, "credential view: a content type that cannot be redacted; refused to a viewer");
        return (axum::http::StatusCode::BAD_GATEWAY, "this content type is not available to this role").into_response();
    }
    let (mut parts, body) = response.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, MAX_REDACT_BYTES).await else {
        tracing::warn!("credential view: response too large to redact; refused to a viewer");
        return (axum::http::StatusCode::BAD_GATEWAY, "response too large to redact for this role").into_response();
    };
    if !json && packed_files::is_packed(&bytes) {
        let (file, reader) = (bytes.clone(), reading.clone());
        let can_be_shown = canary_values::aside(reading.canary.clone().as_ref(), bytes.len().max(PACKED_IS_LONG), move || packed_files::can_be_shown(&file, &|part| reader.changes(part))).await;
        return match can_be_shown {
            Ok(true) => Response::from_parts(parts, Body::from(bytes)),
            Ok(false) => (axum::http::StatusCode::FORBIDDEN, "this packed file is for administrators: it holds something a view-only account does not read, or it cannot be unpacked to look").into_response(),
            Err(_) => (axum::http::StatusCode::BAD_GATEWAY, UPSTREAM_ERROR).into_response(),
        };
    }
    let read = canary_values::aside(reading.canary.clone().as_ref(), bytes.len(), move || redact_bytes(bytes, json, &content_type, &reading)).await;
    let Ok(body) = read else {
        tracing::error!("credential view: an answer could not be redacted; refused to a viewer");
        return (axum::http::StatusCode::BAD_GATEWAY, UPSTREAM_ERROR).into_response();
    };
    parts.headers.remove(header::CONTENT_LENGTH);
    if let Ok(length) = HeaderValue::from_str(&body.len().to_string()) {
        parts.headers.insert(header::CONTENT_LENGTH, length);
    }
    Response::from_parts(parts, Body::from(body))
}

/// A download of text: tables, line-wise JSON, reports.
fn without_typed_passwords(bytes: Bytes, content_type: &str) -> Bytes {
    let essence = content_type.split(';').next().unwrap_or("").trim();
    let markup = essence.ends_with("html") || essence.ends_with("xml") || essence == "text/css" || essence == "text/javascript";
    if !(markup || essence.starts_with("text/") || essence.contains("json")) {
        return bytes;
    }
    let Ok(text) = std::str::from_utf8(&bytes) else { return bytes };
    let clean = if markup { typed_password::without_in_markup(text) } else { typed_password::without(text) };
    clean.map_or(bytes, Bytes::from)
}

fn redact_bytes(bytes: Bytes, json: bool, content_type: &str, reading: &Reading) -> Bytes {
    let parsed = if json { serde_json::from_slice::<Value>(&bytes).ok() } else { None };
    if let Some(mut value) = parsed {
        reading.value(&mut value);
        return serde_json::to_vec(&value).unwrap_or_default().into();
    }
    // A download, or labelled JSON but not JSON (an error text): nothing
    // structured to strip, but text can hold an address somebody typed.
    let mut bytes = without_typed_passwords(bytes, content_type).to_vec();
    if let Some(own) = &reading.canary {
        own.hidden.blank_bytes(&mut bytes, &own.asked);
    }
    let text = (content_type.starts_with("text/") || content_type.contains("json") || content_type.contains("xml")).then(|| std::str::from_utf8(&bytes).ok()).flatten();
    match text {
        Some(text) => reading.text(text).map_or(bytes, String::into_bytes),
        None => {
            reading.ours.blank(&mut bytes, content_type.starts_with("application/vnd.tcpdump.pcap"));
            bytes
        }
    }
    .into()
}

/// Pictures and video are sent on as they are, and the reports: what stands in a
/// PDF is taken out when it is drawn (`report_pdf`, `reports_data`).
fn sent_as_it_is(content_type: &str) -> bool {
    const PACKED: &[&str] = &[
        "image/png", "image/jpeg", "image/gif", "image/webp", "video/", "application/pdf",
    ];
    PACKED.iter().any(|kind| content_type.starts_with(kind))
}

/// Types whose bytes name a thing where they hold its name, so that blanking
/// the bytes hides it. An answer without a type is taken for one of them.
fn is_read_as_text(content_type: &str) -> bool {
    const READ: &[&str] = &[
        "application/zip", "application/gzip", "application/x-7z-compressed", "application/x-rar-compressed", "application/x-ole-storage",
        "application/octet-stream", "application/x-sh", "application/x-executable", "application/x-msdownload", "application/vnd.tcpdump.pcap",
    ];
    let essence = content_type.split(';').next().unwrap_or("").trim();
    essence.is_empty() || essence.starts_with("text/") || essence.ends_with("json") || essence.ends_with("xml") || READ.contains(&essence)
        || ["application/vnd.openxmlformats-", "application/vnd.oasis.opendocument."].iter().any(|kind| essence.starts_with(kind))
}

/// One SSE frame with `change` applied to each `data:` line that holds JSON;
/// other lines (event names, ids, keep-alive comments) pass through.
fn map_sse_data(bytes: &Bytes, change: impl Fn(&mut Value)) -> Bytes {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return bytes.clone();
    };
    if !text.contains("data:") {
        return bytes.clone();
    }
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let (content, newline) = match line.strip_suffix('\n') {
            Some(content) => (content, "\n"),
            None => (line, ""),
        };
        if let Some(data) = content.strip_prefix("data:") {
            let data = data.strip_prefix(' ').unwrap_or(data);
            if let Ok(mut value) = serde_json::from_str::<Value>(data) {
                change(&mut value);
                out.push_str("data: ");
                out.push_str(&value.to_string());
                out.push_str(newline);
                continue;
            }
        }
        out.push_str(line);
    }
    out.into()
}

/// The keys of a canarytoken firing whose link held the token's management
/// credential. New records do not have it; older ones keep it in the store, so
/// it is cut from every answer, whatever the role (APIARY#4475).
const MANAGE_LINK_KEYS: [&str; 2] = ["manage_url", "manageUrl"];

fn names_a_manage_link(bytes: &[u8]) -> bool {
    MANAGE_LINK_KEYS.iter().any(|key| bytes.windows(key.len()).any(|window| window == key.as_bytes()))
}

fn cut_manage_links(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.retain(|key, _| !MANAGE_LINK_KEYS.contains(&key.as_str()));
            map.values_mut().for_each(cut_manage_links);
        }
        Value::Array(items) => items.iter_mut().for_each(cut_manage_links),
        _ => {}
    }
}

/// Every JSON and event-stream answer without [`MANAGE_LINK_KEYS`]. Stored
/// documents are not touched.
pub async fn without_manage_links(response: Response) -> Response {
    let content_type = response.headers().get(header::CONTENT_TYPE).and_then(|value| value.to_str().ok()).unwrap_or("").to_ascii_lowercase();
    if content_type.starts_with("text/event-stream") {
        let (parts, body) = response.into_parts();
        let stream = body.into_data_stream().map(|chunk| {
            chunk.map(|bytes| if names_a_manage_link(&bytes) { map_sse_data(&bytes, cut_manage_links) } else { bytes })
        });
        return Response::from_parts(parts, Body::from_stream(stream));
    }
    if !content_type.starts_with("application/json") {
        return response;
    }
    let (mut parts, body) = response.into_parts();
    // The body is a JSON answer this process built and already holds.
    let Ok(bytes) = axum::body::to_bytes(body, usize::MAX).await else {
        return (axum::http::StatusCode::BAD_GATEWAY, UPSTREAM_ERROR).into_response();
    };
    if !names_a_manage_link(&bytes) {
        return Response::from_parts(parts, Body::from(bytes));
    }
    let Ok(mut value) = serde_json::from_slice::<Value>(&bytes) else {
        return Response::from_parts(parts, Body::from(bytes));
    };
    cut_manage_links(&mut value);
    parts.headers.remove(header::CONTENT_LENGTH);
    Response::from_parts(parts, Body::from(serde_json::to_vec(&value).unwrap_or_default()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SECRET: &str = "Sentinel-Pa55";

    fn cowrie_event() -> Value {
        json!({
            "@timestamp": "2026-12-01T10:00:00Z",
            "event": {"sensor": "cowrie"},
            "user": {"name": "admin", "password": SECRET},
            "honeypot": {
                "eventid": "cowrie.login.failed", "session": "a1b2c3", "username": "admin",
                "password": SECRET, "canonical_user": "admin", "canonical_pass": SECRET,
                "message": format!("login attempt [admin/{SECRET}] failed"),
                "event": {"Password": SECRET, "User": "admin"}
            }
        })
    }

    #[tokio::test]
    async fn no_answer_carries_a_firings_manage_link() {
        let row = json!({"rows": [{"record": {"honeypot": {"sensor": "canarytokens", "src_ip": "192.0.2.7", "manage_url": "https://canary.test/manage?x=1"}}}], "manageUrl": "https://canary.test/m"});
        for (content_type, body) in [("application/json", row.to_string()), ("text/event-stream", format!("event: rows\ndata: {row}\n\n"))] {
            let response = ([(header::CONTENT_TYPE, content_type)], body).into_response();
            let sent = axum::body::to_bytes(without_manage_links(response).await.into_body(), 4096).await.expect("body");
            let sent = String::from_utf8(sent.to_vec()).expect("text");
            assert!(!sent.contains("manage") && sent.contains("192.0.2.7"), "{content_type}: {sent}");
        }
    }

    /// The exception for a web decoy's request body reaches no canarytoken and no
    /// messaging decoy, also if a description said that they speak only HTTP.
    #[test]
    fn only_a_web_decoys_payload_is_a_request_body() {
        let web = crate::sensor_catalog::web_sensors();
        assert!(web.iter().any(|sensor| sensor == "elasticpot"));
        for sensor in ["canarytokens", "sentrypeer", "multipot", "syslog", "some-broker"] {
            assert!(!web.iter().any(|one| one == sensor), "{sensor}");
            let mut event = json!({"event": {"sensor": sensor}, "honeypot": {"sensor": sensor, "payload": "hush", "src_ip": "192.0.2.7"}});
            if sensor == "canarytokens" {
                event["honeypot"]["token_type"] = json!("web");
            }
            strip_secrets(&mut event);
            assert!(!event.to_string().contains("hush") && event.to_string().contains("192.0.2.7"), "{event}");
        }
        let mut message = json!({"payload": "GET / HTTP/1.1", "content": "hush", "sip_message": "hush"});
        hide_values(&mut message, true);
        assert!(message["payload"] == "GET / HTTP/1.1" && !message.to_string().contains("hush"), "{message}");
        let mut firing = json!({"sensor": "canarytokens", "token_type": "web", "src_ip": "192.0.2.7", "payload": "hush"});
        hide_values(&mut firing, true);
        strip_canary_ids(firing.as_object_mut().unwrap());
        assert_eq!(firing, json!({"sensor": "canarytokens", "src_ip": "192.0.2.7"}));
    }

    #[test]
    fn a_raw_event_keeps_its_account_and_loses_every_password() {
        let mut doc = cowrie_event();
        strip_secrets(&mut doc);
        let text = doc.to_string();
        assert!(!text.contains(SECRET), "{text}");
        assert_eq!(doc["honeypot"]["username"], "admin");
        assert_eq!(doc["honeypot"]["canonical_user"], "admin");
        assert_eq!(doc["user"]["name"], "admin");
        assert_eq!(doc["honeypot"]["session"], "a1b2c3", "a session id is not a secret");
        assert_eq!(doc["honeypot"]["message"], "login attempt [admin/[redacted]] failed");
    }

    #[test]
    fn a_canarytoken_firing_stays_an_event_and_loses_what_it_was() {
        const ID: &str = "exampletoken0123456789abc";
        let mut doc = json!({
            "event": {"sensor": "canarytokens"},
            "honeypot": {
                "sensor": "canarytokens", "token": ID, "token_type": "ms_word", "channel": "HTTP",
                "memo": "payroll share", "src_ip": "192.0.2.7", "timestamp": "2026-12-14T05:20:37Z",
                "manage_url": format!("http://canary.example/manage?token={ID}&auth=0a1b2c"),
                "public_domain": "canary.example",
                "src_data": {"useragent": "ms-office", "host": format!("{}.canary.example", ID.to_uppercase())},
                "additional_data": {"request_args": {ID: ["1"]}, "location": format!("http://canary.example/{ID}/x.gif")}
            }
        });
        strip_secrets(&mut doc);
        let text = doc.to_string();
        assert!(!text.to_ascii_lowercase().contains(ID), "{text}");
        for hidden in ["0a1b2c", "payroll", "ms_word", "canary.example", "ms-office"] {
            assert!(!text.contains(hidden), "{hidden}: {text}");
        }
        assert_eq!(doc["honeypot"], json!({"sensor": "canarytokens", "src_ip": "192.0.2.7", "timestamp": "2026-12-14T05:20:37Z"}));
    }

    #[test]
    fn a_token_field_of_another_sensor_is_not_a_canarytoken() {
        let mut doc = json!({"honeypot": {"sensor": "api-honeypot", "token": "exampletoken0123456789abc", "path": "/v1"}});
        strip_secrets(&mut doc);
        // Hidden as a captured token (#90), not cut down as a firing.
        assert_eq!(doc, json!({"honeypot": {"sensor": "api-honeypot", "token": "[redacted]", "path": "/v1"}}));
    }

    #[test]
    fn messages_and_captured_keys_say_that_they_are_there() {
        let mut doc = json!({"event": {"sensor": "another-decoy"}, "honeypot": {
            "content": "meet at noon", "headers": {"X-Api-Key": "hush-a", "Cookie": "hush-b", "Accept": "text/plain"},
            "session_token": "hush-c", "secret_b64": "aHVzaA==", "token_type": "bearer", "nested": [{"private_key": {"pem": "hush-d"}}]},
            "zeek": {"payload": "hush-e", "payload_len": 6}});
        let coded = json!({"proto": "other", "content": "aHVzaC1m", "content_encoding": "base64", "api_key": ""});
        let hl7 = json!({"proto": "hl7", "event": "message", "data": "hush-g"});
        for record in [coded, hl7] {
            let mut seen = record.clone();
            hide_record_values(&mut seen);
            assert!(!seen.to_string().contains("hush") && !seen.to_string().contains("aHVz"), "{seen}");
            assert!(seen.to_string().contains("[message of 6 bytes, administrators only]"), "{seen}");
        }
        strip_secrets(&mut doc);
        let once = doc.clone();
        strip_secrets(&mut doc);
        assert_eq!(doc, once, "both layers may run");
        assert!(!doc.to_string().contains("hush"), "{doc}");
        assert_eq!(doc["honeypot"]["content"], "[message of 12 bytes, administrators only]");
        assert_eq!((&doc["honeypot"]["headers"]["Accept"], &doc["honeypot"]["token_type"], &doc["zeek"]["payload_len"]), (&json!("text/plain"), &json!("bearer"), &json!(6)));
        // The same names as other programs write them.
        let mut other = json!({"honeypot": {"Content": "hush", "accessToken": "hush", "clientSecret": "hush", "jwt": "hush", "tokenType": "bearer", "tokenizer": "bpe"}});
        strip_secrets(&mut other);
        assert!(!other.to_string().contains("hush"), "{other}");
        assert_eq!((&other["honeypot"]["tokenType"], &other["honeypot"]["tokenizer"]), (&json!("bearer"), &json!("bpe")));
        // A coding that is none does not count below zero.
        assert_eq!(message_note("=", Sizes { base64: true, ..Sizes::default() }), "[message of 0 bytes, administrators only]");
        // An answer's own `content` is not a captured message.
        let mut own = json!({"content": "how to read this page", "token": "page-3"});
        let before = own.clone();
        strip_secrets(&mut own);
        assert_eq!(own, before);
    }

    /// apiary-backend#261: the size is the one the sensor states, from the same
    /// object as the message.
    #[test]
    fn a_message_is_as_long_as_the_sensor_says() {
        let note = |record: Value| {
            let mut record = json!({"honeypot": record});
            strip_secrets(&mut record);
            let text = record["honeypot"]["content"].as_str().unwrap().to_string();
            let once = record.clone();
            strip_secrets(&mut record);
            assert_eq!(record, once, "both layers may run");
            text
        };
        for (record, sizes) in [
            // A, a tab and B, stored as four characters.
            (json!({"content": "A\\tB", "content_encoding": "escaped", "content_bytes": 3}), "3 bytes"),
            (json!({"content": "A\\tB", "content_encoding": "escaped"}), "4 bytes in its stored form"),
            (json!({"content": "A\\tB", "content_encoding": "escaped", "content_bytes": -3}), "4 bytes in its stored form"),
            (json!({"content": "A\\tB", "content_encoding": "escaped", "content_bytes": "3"}), "4 bytes in its stored form"),
            (json!({"content": "gr\u{fc}n"}), "5 bytes"),
            (json!({"content": "aHVzaC1mZw==", "content_encoding": "base64"}), "7 bytes"),
            (json!({"content": "A\\tB", "content_encoding": "escaped", "content_bytes": 3, "content_cut": true, "size": 9018}), "9018 bytes, the first 3 kept"),
            (json!({"content": "hush", "content_bytes": 4, "content_cut": true, "content_original_bytes": 9000, "size": 9018}), "9000 bytes, the first 4 kept"),
            (json!({"content": "hush", "content_bytes": 4, "content_cut": true}), "more than the 4 bytes kept"),
        ] {
            assert_eq!(note(record), format!("[message of {sizes}, administrators only]"));
        }
        // Two messages in one record, each with its own size.
        let mut nested = json!({"honeypot": {"content_bytes": 99, "parts": [
            {"content": "A\\tB", "content_encoding": "escaped", "content_bytes": 3}, {"content": "C\\tD", "content_encoding": "escaped"}]}});
        strip_secrets(&mut nested);
        assert_eq!(nested["honeypot"]["parts"][0]["content"], "[message of 3 bytes, administrators only]");
        assert_eq!(nested["honeypot"]["parts"][1]["content"], "[message of 4 bytes in its stored form, administrators only]");
    }

    #[test]
    fn credential_pair_lists_keep_the_account_half() {
        let mut doc = json!({
            "credentials": ["root / toor", "root / 1234", "admin / admin", "guest"],
            "signals": {"creds": ["ubnt / ubnt"]},
            "creds": 12
        });
        strip_secrets(&mut doc);
        assert_eq!(doc["credentials"], json!(["root / [redacted]", "admin / [redacted]", "guest"]));
        assert_eq!(doc["signals"]["creds"], json!(["ubnt / [redacted]"]));
        assert_eq!(doc["creds"], 12, "a count is not a pair");
    }

    #[test]
    fn secret_indicators_are_dropped_and_username_indicators_kept() {
        let mut doc = json!({
            "kinds": {
                "credential": [{"kind": "credential", "value": "root:toor"}],
                "password": [{"kind": "password", "value": "toor"}],
                "username": [{"kind": "username", "value": "root"}]
            },
            "groups": [
                {"kind": "credential", "label": "Credentials", "items": [{"id": "ioc:credential:root:toor"}]},
                {"kind": "source", "label": "Sources", "items": [{"id": "ip:192.0.2.1"}]}
            ],
            "results": [{"type": "password", "value": "toor"}, {"type": "ip", "value": "192.0.2.1"}]
        });
        strip_secrets(&mut doc);
        let text = doc.to_string();
        assert!(!text.contains("toor"), "{text}");
        assert_eq!(doc["kinds"]["username"][0]["value"], "root");
        assert_eq!(doc["groups"].as_array().unwrap().len(), 1);
        assert_eq!(doc["results"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn names_that_merely_contain_pass_are_kept() {
        let mut doc = json!({"bypass": 1, "compass": "n", "passive_dns": ["x"], "passed": true, "pass_rate": 0.5});
        let before = doc.clone();
        strip_secrets(&mut doc);
        assert_eq!(doc, before);
        assert!(is_secret_key("canonical_pass") && is_secret_key("Password") && is_secret_key("bait_passwords") && is_secret_key("pwd"));
    }

    #[test]
    fn the_login_message_redaction_leaves_other_text_alone() {
        assert_eq!(redact_login_message("login attempt [root/a/b] succeeded").as_deref(), Some("login attempt [root/[redacted]] succeeded"));
        assert_eq!(redact_login_message("CMD: ls -la"), None);
        assert_eq!(redact_login_message("login attempt [root/[redacted]] failed"), None);
    }

    #[test]
    fn live_feed_frames_are_redacted_line_by_line() {
        let frame = format!("event: events\ndata: {}\n\n: keep-alive\n", json!([cowrie_event()]));
        let out = map_sse_data(&Bytes::from(frame), |value| Reading::default().value(value));
        let text = std::str::from_utf8(&out).unwrap();
        assert!(!text.contains(SECRET), "{text}");
        assert!(text.starts_with("event: events\ndata: [") && text.ends_with("\n\n: keep-alive\n"), "{text}");
    }

    #[tokio::test]
    async fn a_json_response_is_redacted_and_its_length_rewritten() {
        let response = axum::Json(json!({"rows": [cowrie_event()]})).into_response();
        let response = redact_response(response).await;
        let length: usize = response.headers()[header::CONTENT_LENGTH].to_str().unwrap().parse().unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert_eq!(body.len(), length);
        assert!(!String::from_utf8_lossy(&body).contains(SECRET));
    }

    #[tokio::test]
    async fn a_server_error_text_does_not_quote_elasticsearch_to_a_viewer() {
        let response = (axum::http::StatusCode::BAD_GATEWAY, format!("no id in response: {{\"password\":\"{SECRET}\"}}")).into_response();
        let response = redact_response(response).await;
        assert_eq!(response.status(), axum::http::StatusCode::BAD_GATEWAY);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert_eq!(&body[..], UPSTREAM_ERROR.as_bytes());
    }

    #[tokio::test]
    async fn a_csv_or_text_response_is_left_to_layer_one() {
        let response = ([(header::CONTENT_TYPE, "text/csv")], "a,b\n1,2\n").into_response();
        let body = axum::body::to_bytes(redact_response(response).await.into_body(), usize::MAX).await.unwrap();
        assert_eq!(&body[..], b"a,b\n1,2\n");
    }

    /// Any type that can be read as text is blanked, whatever it is called, and
    /// one that is not known is not sent to a viewer.
    #[tokio::test]
    async fn a_viewer_is_sent_no_text_under_another_type() {
        const ID: &str = "exampletoken0123456789abc";
        let hidden = crate::canary_values::Hidden::new([ID.to_string()].into(), Default::default());
        let own = crate::canary_values::Request { hidden: std::sync::Arc::new(hidden), asked: Default::default(), account: "".into(), reason: Default::default() };
        for (kind, sent) in [
            ("application/x-asciicast+json", true), ("application/x-ndjson", true), ("image/svg+xml", true), ("application/x-sh", true), ("", true),
            ("application/x-something-new", false),
        ] {
            let response = ([(header::CONTENT_TYPE, kind)], format!("see /x/{ID}\n")).into_response();
            let answer = crate::canary_values::scope(own.clone(), redact_response(response)).await;
            assert_eq!(answer.status().is_success(), sent, "{kind}");
            let body = axum::body::to_bytes(answer.into_body(), usize::MAX).await.unwrap();
            assert!(!String::from_utf8_lossy(&body).contains(ID), "{kind}: {body:?}");
        }
        let picture = ([(header::CONTENT_TYPE, "image/png")], ID).into_response();
        let answer = crate::canary_values::scope(own, redact_response(picture)).await;
        assert_eq!(axum::body::to_bytes(answer.into_body(), usize::MAX).await.unwrap(), ID.as_bytes(), "a picture is sent as it is");
    }

    #[test]
    fn a_firing_s_id_goes_from_the_whole_document() {
        let id = "abcdefghij0123456789klmno";
        let mut doc = json!({
            "event": {"sensor": "canarytokens"},
            "url": {"path": format!("/images/{id}/index.html"), "domain": format!("{}.canary.test", id.to_uppercase())},
            "source": {"ip": "192.0.2.7"},
            "honeypot": {"sensor": "canarytokens", "token": id, "token_type": "web", "manage_url": format!("https://canary.test/manage?token={id}"),
                "memo": "file server", "request": format!("GET /images/{id}/index.html")},
        });
        strip_secrets(&mut doc);
        assert!(!doc.to_string().to_lowercase().contains(id), "{doc}");
        assert_eq!(doc["url"]["path"], "/images/[redacted]/index.html");
        assert_eq!((doc["honeypot"].get("memo"), doc["source"]["ip"].as_str()), (None, Some("192.0.2.7")));
        // Another sensor's document keeps every text.
        let mut other = json!({"honeypot": {"sensor": "cowrie", "token": id}, "url": {"path": format!("/{id}")}});
        strip_secrets(&mut other);
        // Its texts stay; its token is a captured one (#90).
        assert_eq!((other["url"]["path"].as_str(), other["honeypot"]["token"].as_str()), (Some(format!("/{id}").as_str()), Some("[redacted]")));
    }

    #[tokio::test]
    async fn the_scope_is_visible_inside_and_not_outside() {
        assert!(!accounts_only());
        assert!(scope(true, async { accounts_only() }).await);
        assert!(!scope(false, async { accounts_only() }).await);
        assert!(!accounts_only());
    }

    /// A made-up address with a password, joined here so that no scanner reads
    /// the test data as a real login.
    fn typed_address() -> String {
        format!("http://{}@h1.example/x", ["amber", SECRET].join(":"))
    }

    #[test]
    fn a_viewer_reads_a_command_without_the_password_in_its_address() {
        let address = typed_address();
        let shown = "http://amber:[redacted]@h1.example/x";
        let digest: String = Sha256::digest(address.as_bytes()).iter().map(|byte| format!("{byte:02x}")).collect();
        let payload = {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode(format!("GET /?u={address} HTTP/1.1"))
        };
        let mut answer = json!({
            "events": [{"command": format!("cd /tmp; wget {address}"), "record": {"honeypot": {"input": format!("wget {address}")}, "event": {"sensor": "cowrie"}, "@timestamp": "x"}}],
            "facets": {address.as_str(): 2, format!("{address}?"): 1, "http://192.0.2.2/": 3},
            "seen": {"url": address, "sha256": digest, "hash": "00"}, "eve": {"payload": payload},
        });
        strip_secrets(&mut answer);
        assert!(!answer.to_string().contains(SECRET) && !answer.to_string().contains(&digest), "{answer}");
        assert_eq!(answer["events"][0]["command"], format!("cd /tmp; wget {shown}"));
        assert_eq!(answer["events"][0]["record"]["honeypot"]["input"], format!("wget {shown}"));
        assert_eq!(answer["facets"], json!({shown: 2, format!("{shown}?"): 1, "http://192.0.2.2/": 3}));
        assert_eq!(answer["seen"], json!({"url": shown, "sha256": REDACT_MARKER, "hash": "00"}));
        assert_ne!(answer["eve"]["payload"], payload);
        let once = answer.clone();
        strip_secrets(&mut answer);
        assert_eq!(answer, once, "a second pass changes nothing");
        // Two addresses that differ in the password only are one to a viewer.
        let mut counts = json!({address.as_str(): 2, address.replace(SECRET, "other"): 5});
        strip_secrets(&mut counts);
        assert_eq!(counts, json!({shown: 7}));
    }

    #[tokio::test]
    async fn a_download_of_text_loses_typed_passwords_too() {
        for kind in ["text/csv; charset=utf-8", "application/x-ndjson", "text/markdown", "text/html"] {
            let response = ([(header::CONTENT_TYPE, kind)], format!("a,b\n1,\"wget {}\"\n", typed_address())).into_response();
            let response = redact_response(response).await;
            assert_eq!(response.headers()[header::CONTENT_TYPE], kind);
            let length: usize = response.headers()[header::CONTENT_LENGTH].to_str().unwrap().parse().unwrap();
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
            assert_eq!(bytes.len(), length);
            assert_eq!(String::from_utf8(bytes.to_vec()).unwrap(), "a,b\n1,\"wget http://amber:[redacted]@h1.example/x\"\n", "{kind}");
        }
    }
}
