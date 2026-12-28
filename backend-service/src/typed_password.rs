//! Takes the password out of an address or a command somebody typed.
//!
//! A viewer reads what an attacker typed, but not the password in it (Xore,
//! 2026-12-28). `wget http://name:hunter2@host.example/x` is shown as
//! `wget http://name:[redacted]@host.example/x`; everything around the password stays.
//! The forms:
//!
//! - `scheme://name:password@host`, at every address of a text, also one inside
//!   the query of another, and also when the password holds an unescaped `/`,
//!   `?` or `#`;
//! - `name:password@host` without a scheme;
//! - `-u name:password`, `--user name:password` and `--password=...`;
//! - `password=...`, `PGPASSWORD=...` anywhere, and in the query of an address
//!   also the names that say little elsewhere ([`names_a_secret`]);
//! - a key or token in the place of the account: `https://KEY@host/`;
//! - the commands, headers and lines of a protocol in [`forms`].
//!
//! Percent signs, `\u0040`, `\x40`, `&#64;` and the wide forms of the signs are
//! read through, up to three layers. In doubt a text loses more, not less. One
//! thing is read as every client reads it: `http://name:80/x@y` is a port and a
//! path, not a password. The list of forms cannot be complete, and the page
//! that shows typed text says so.
//!
//! Every pass is linear in the length of the text: the text is the attacker's.

mod forms;

use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

use crate::credential_view::{is_access_name, is_secret_key, words};
use crate::secrets_boundary::REDACT_MARKER;
pub use forms::command_words;

/// One character as it is read, and the bytes of the text that spell it.
#[derive(Clone, Copy)]
struct Glyph {
    c: char,
    from: usize,
    to: usize,
    /// How many layers of coding it was read through.
    coded: u8,
}

/// `text` without the passwords typed in it; `None` when there is none.
pub fn without(text: &str) -> Option<String> {
    cut(text, find(text, Reading::Text))
}

/// The same for a document whose own markup has colons and `@` signs (HTML):
/// only addresses with a scheme.
pub fn without_in_markup(text: &str) -> Option<String> {
    cut(text, find(text, Reading::Markup))
}

/// The same for text kept as base64; `None` also when `coded` is not that.
pub fn without_in_base64(coded: &str) -> Option<String> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    // Shorter than `a:b@c`.
    if coded.len() < 8 {
        return None;
    }
    let bytes = STANDARD.decode(coded).ok()?;
    let text: String = bytes.iter().map(|byte| char::from(*byte)).collect();
    // Every character came from one byte or is the marker's.
    let clean: Vec<u8> = without(&text)?.chars().map(|c| u32::from(c) as u8).collect();
    Some(STANDARD.encode(clean))
}

/// Overwrites the passwords in what a terminal received or sent, byte by byte,
/// so that the stream keeps its length. Says whether there were any.
pub fn blank_terminal(stream: &mut [u8]) -> bool {
    let text: String = stream.iter().map(|byte| char::from(*byte)).collect();
    // From an offset in `text` (two bytes for a byte from 0x80) to one in the stream.
    let mut at = Vec::with_capacity(text.len() + 1);
    for (n, c) in text.chars().enumerate() {
        at.extend(std::iter::repeat_n(n, c.len_utf8()));
    }
    at.push(stream.len());
    let found = find(&text, Reading::Terminal);
    for range in &found {
        stream[at[range.start]..at[range.end]].fill(b'*');
    }
    !found.is_empty()
}

fn cut(text: &str, found: Vec<Range<usize>>) -> Option<String> {
    if found.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(text.len());
    let mut from = 0;
    for range in found {
        out.push_str(&text[from..range.start]);
        out.push_str(REDACT_MARKER);
        from = range.end;
    }
    out.push_str(&text[from..]);
    Some(out)
}

#[derive(Clone, Copy, PartialEq)]
enum Reading {
    Text,
    Markup,
    /// Control sequences between the characters are not part of what is read.
    Terminal,
}

/// Every form without one of the signs [`may_hold_one`] looks for has one of these.
static NAMED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i-u)pas|pwd|pw=|psw|auth|cookie|token|secret|key|jwt|bearer|contrasena|sess|login|net1?(\.exe)? +us|/p:|\bsu\b").expect("the names are a valid expression"));

/// Whether a text can hold one of the forms at all. Nearly none can, and every
/// text a viewer is sent is asked.
fn may_hold_one(text: &str, reading: Reading) -> bool {
    let bytes = text.as_bytes();
    let mut coded = reading == Reading::Terminal;
    let (mut equals, mut question, mut dash) = (false, false, false);
    for (n, byte) in bytes.iter().enumerate() {
        match byte {
            b'@' => return true,
            // The last starts a wide sign.
            b'%' | b'\\' | 0xef => coded = true,
            b'&' => coded = coded || matches!(bytes.get(n + 1), Some(b'#' | b'c')),
            b'=' => equals = true,
            b'?' => question = true,
            b'-' => dash = dash || n == 0 || !bytes[n - 1].is_ascii_alphanumeric(),
            _ => {}
        }
    }
    coded || dash || (equals && question) || NAMED.is_match(text)
}

fn read(text: &str, reading: Reading) -> Vec<Glyph> {
    let mut glyphs: Vec<Glyph> = text.char_indices().map(|(from, c)| Glyph { c: narrow(c), from, to: from + c.len_utf8(), coded: 0 }).collect();
    if reading == Reading::Terminal {
        glyphs = without_controls(&glyphs);
    }
    for _ in 0..3 {
        if !glyphs.iter().any(|glyph| matches!(glyph.c, '%' | '\\' | '&')) {
            break;
        }
        let Some(read) = decoded(&glyphs) else { break };
        glyphs = read;
    }
    glyphs
}

/// `＠` and `：` as the signs they stand for.
fn narrow(c: char) -> char {
    match c {
        '\u{ff01}'..='\u{ff5e}' => char::from_u32(u32::from(c) - 0xfee0).unwrap_or(c),
        _ => c,
    }
}

/// The sign an HTML name at `at` stands for, and how long the name is.
fn entity(glyphs: &[Glyph], at: usize) -> Option<(u32, usize)> {
    let name: String = glyphs[at + 1..].iter().take(9).map(|glyph| glyph.c.to_ascii_lowercase()).take_while(|c| *c != ';').collect();
    if glyphs.get(at + 1 + name.chars().count())?.c != ';' {
        return None;
    }
    let code = match name.as_str() {
        "commat" => u32::from('@'),
        "colon" => u32::from(':'),
        _ => {
            let digits = name.strip_prefix('#')?;
            digits.strip_prefix('x').map_or_else(|| digits.parse().ok(), |hex| u32::from_str_radix(hex, 16).ok())?
        }
    };
    Some((code, name.chars().count() + 2))
}

/// One layer of coding taken off; `None` when there is none.
fn decoded(glyphs: &[Glyph]) -> Option<Vec<Glyph>> {
    let hex = |at: usize, digits: usize| -> Option<u32> {
        glyphs.get(at..at + digits)?.iter().try_fold(0, |value, glyph| Some(value * 16 + glyph.c.to_digit(16)?))
    };
    let mut out = Vec::with_capacity(glyphs.len());
    let (mut at, mut changed) = (0, false);
    while at < glyphs.len() {
        let read = match (glyphs[at].c, glyphs.get(at + 1).map(|glyph| glyph.c)) {
            ('%', _) => hex(at + 1, 2).map(|code| (code, 3)),
            ('\\', Some('u' | 'U')) => hex(at + 2, 4).map(|code| (code, 6)),
            ('\\', Some('x')) => hex(at + 2, 2).map(|code| (code, 4)),
            ('\\', Some('/')) => Some((u32::from('/'), 2)),
            ('&', Some('#' | 'c' | 'C')) => entity(glyphs, at),
            _ => None,
        };
        match read {
            Some((code, length)) => {
                let spelled = &glyphs[at..at + length];
                let coded = spelled.iter().map(|glyph| glyph.coded).max().unwrap_or(0) + 1;
                out.push(Glyph { c: char::from_u32(code).unwrap_or('\u{fffd}'), from: spelled[0].from, to: spelled[length - 1].to, coded });
                at += length;
                changed = true;
            }
            None => {
                out.push(glyphs[at]);
                at += 1;
            }
        }
    }
    changed.then_some(out)
}

/// A terminal's characters without its control sequences; line ends stay.
fn without_controls(glyphs: &[Glyph]) -> Vec<Glyph> {
    let mut out = Vec::with_capacity(glyphs.len());
    let mut at = 0;
    while at < glyphs.len() {
        let c = glyphs[at].c;
        if c == '\u{1b}' {
            at += 1;
            if glyphs.get(at).is_some_and(|glyph| glyph.c == '[') {
                at += 1;
                while glyphs.get(at).is_some_and(|glyph| matches!(glyph.c, '\u{20}'..='\u{3f}')) {
                    at += 1;
                }
            }
            at += 1;
            continue;
        }
        if !c.is_control() || matches!(c, '\n' | '\r' | '\t') {
            out.push(glyphs[at]);
        }
        at += 1;
    }
    out
}

const NOWHERE: usize = usize::MAX;

/// Where words and quoted parts end, and where the last `@` before a place is.
struct Marks {
    word: Vec<usize>,
    quoted: [Vec<usize>; 3],
    at_sign: Vec<usize>,
}

const QUOTES: [char; 3] = ['"', '\'', '`'];

impl Glyph {
    /// A blank written as itself. A coded one can stand in a password.
    fn ends_word(&self) -> bool {
        self.coded == 0 && (self.c.is_whitespace() || self.c.is_control() || matches!(self.c, '<' | '>'))
    }
}

/// The next character of a kind, for places that only go forward: each
/// character is looked at once for each layer of coding.
#[derive(Default)]
struct Next([usize; 4]);

impl Next {
    fn from(&mut self, glyphs: &[Glyph], at: usize, layer: u8, kind: impl Fn(char) -> bool) -> usize {
        let known = &mut self.0[usize::from(layer.min(3))];
        if *known < at || *known == 0 {
            *known = glyphs[at..].iter().position(|glyph| glyph.coded <= layer && kind(glyph.c)).map_or(glyphs.len(), |n| at + n);
        }
        *known
    }
}

impl Marks {
    fn of(glyphs: &[Glyph]) -> Marks {
        let length = glyphs.len();
        let mut marks = Marks { word: vec![length; length + 1], quoted: std::array::from_fn(|_| vec![length; length + 1]), at_sign: vec![NOWHERE; length + 1] };
        let mut ends = [length; 3];
        let mut word = length;
        for at in (0..length).rev() {
            let c = glyphs[at].c;
            let escaped = at > 0 && glyphs[at - 1].c == '\\';
            if glyphs[at].ends_word() && !(escaped && c == ' ') {
                word = at;
            }
            if c == '\n' && glyphs[at].coded == 0 {
                ends = [at; 3];
            }
            for (n, quote) in QUOTES.iter().enumerate() {
                if c == *quote {
                    ends[n] = at;
                }
                marks.quoted[n][at] = ends[n];
            }
            marks.word[at] = word;
        }
        let mut last = NOWHERE;
        for (at, glyph) in glyphs.iter().enumerate() {
            marks.at_sign[at] = last;
            if glyph.c == '@' {
                last = at;
            }
        }
        marks.at_sign[length] = last;
        marks
    }

    /// The end of the word that starts at `at`: of the quoted part when a
    /// quote stands in front of it.
    fn end(&self, glyphs: &[Glyph], at: usize) -> usize {
        let opened = at.checked_sub(1).and_then(|before| QUOTES.iter().position(|quote| *quote == glyphs[before].c));
        match opened.map(|n| self.quoted[n][at]) {
            // The shell joins what follows a closing quote to the word.
            Some(end) if glyphs.get(end).is_some_and(|glyph| glyph.c != '\n') && !glyphs.get(end + 1).is_some_and(|glyph| glyph.c.is_alphanumeric() || matches!(glyph.c, '@' | '$' | '"' | '\'')) => end,
            _ => self.word[at],
        }
    }

    /// The last `@` in `from..to`.
    fn last_at_sign(&self, from: usize, to: usize) -> Option<usize> {
        let at = self.at_sign[to];
        (at != NOWHERE && at >= from).then_some(at)
    }
}

/// The longest piece of a line that is read at once, and how much of the piece
/// before is read again with the next one.
const PIECE: usize = 1 << 20;
const OVERLAP: usize = 8 << 10;

/// None of the forms goes over the end of a line, so a long text is read line
/// by line, and nearly every line is only looked at once. A line of megabytes
/// is read in pieces.
fn find(text: &str, reading: Reading) -> Vec<Range<usize>> {
    let mut found = Vec::new();
    let mut from = 0;
    for line in text.split_inclusive('\n') {
        let mut at = 0;
        while at < line.len() {
            let start = line.floor_char_boundary(at.saturating_sub(OVERLAP));
            let end = line.floor_char_boundary(line.len().min(at + PIECE));
            let piece = &line[start..end];
            if may_hold_one(piece, reading) {
                found.extend(find_in(piece, reading).into_iter().map(|range| from + start + range.start..from + start + range.end));
            }
            at = end;
        }
        from += line.len();
    }
    joined(found)
}

/// In order, those that touch the same text as one.
fn joined(mut found: Vec<Range<usize>>) -> Vec<Range<usize>> {
    found.sort_by_key(|range| range.start);
    let mut out: Vec<Range<usize>> = Vec::with_capacity(found.len());
    for range in found {
        match out.last_mut() {
            Some(last) if range.start < last.end => last.end = last.end.max(range.end),
            _ => out.push(range),
        }
    }
    out
}

fn find_in(text: &str, reading: Reading) -> Vec<Range<usize>> {
    let glyphs = read(text, reading);
    let marks = Marks::of(&glyphs);
    let mut found = Vec::new();
    addresses(&glyphs, &marks, &mut found);
    if reading != Reading::Markup {
        without_scheme(&glyphs, &marks, &mut found);
        options(&glyphs, &marks, &mut found);
        forms::commands(&glyphs, &marks, &mut found);
        forms::headers(&glyphs, &marks, &mut found);
    }
    parameters(&glyphs, &marks, &mut found);
    found.retain(|range| !range.is_empty() && !is_marker(&glyphs[range.clone()]));
    // From characters to the bytes that spell them.
    joined(found).into_iter().map(|range| glyphs[range.start].from..glyphs[range.end - 1].to).collect()
}

/// What stands where a password stood: nothing is left to take out.
fn is_marker(glyphs: &[Glyph]) -> bool {
    glyphs.len() == REDACT_MARKER.len() && glyphs.iter().zip(REDACT_MARKER.chars()).all(|(glyph, c)| glyph.c == c)
}

fn is_slash(c: char) -> bool {
    matches!(c, '/' | '\\')
}

/// Where the name and password of an address would start: behind `://`. A few
/// clients also take one slash for the schemes everybody uses.
fn behind_scheme(glyphs: &[Glyph], colon: usize) -> Option<usize> {
    if glyphs[colon].c != ':' || colon == 0 || !glyphs[colon - 1].c.is_ascii_alphanumeric() {
        return None;
    }
    let slashes = glyphs[colon + 1..].iter().take_while(|glyph| is_slash(glyph.c)).count();
    if slashes == 0 {
        return None;
    }
    if slashes == 1 {
        let name: String = glyphs[colon.saturating_sub(5)..colon].iter().map(|glyph| glyph.c.to_ascii_lowercase()).collect();
        if !["http", "https", "ftp", "ftps"].iter().any(|scheme| name.strip_suffix(scheme).is_some_and(|rest| !rest.ends_with(|c: char| c.is_ascii_alphanumeric()))) {
            return None;
        }
    }
    Some(colon + 1 + slashes)
}

fn addresses(glyphs: &[Glyph], marks: &Marks, found: &mut Vec<Range<usize>>) {
    for colon in 0..glyphs.len() {
        let Some(start) = behind_scheme(glyphs, colon) else { continue };
        // The quote that opens the word stands in front of the scheme.
        let mut scheme = colon;
        while scheme > 0 && colon - scheme < 32 && (glyphs[scheme - 1].c.is_ascii_alphanumeric() || matches!(glyphs[scheme - 1].c, '+' | '-' | '.')) {
            scheme -= 1;
        }
        let end = marks.end(glyphs, scheme).max(start);
        // A slash ends the host part only when it is written like the scheme's
        // own; one that is coded once more belongs to the password.
        let layer = glyphs[colon].coded.max(glyphs[colon + 1].coded);
        let ends_host = |glyph: &Glyph| matches!(glyph.c, '/' | '?' | '#' | '\\') && glyph.coded <= layer;
        let host_end = glyphs[start..end].iter().position(ends_host).map_or(end, |at| start + at);
        let from = if glyphs[start..host_end].first().is_some_and(|glyph| glyph.c == '[') {
            glyphs[start..host_end].iter().position(|glyph| glyph.c == ']').map_or(start, |at| start + at)
        } else {
            start
        };
        let Some(name_end) = glyphs[from..host_end].iter().position(|glyph| glyph.c == ':').map(|at| from + at) else {
            found.extend(marks.last_at_sign(start, host_end).map(|at| start..at).filter(|name| is_key(&glyphs[name.clone()])));
            continue;
        };
        if let Some(at) = marks.last_at_sign(start, host_end) {
            if at > name_end {
                found.push(name_end + 1..at);
            }
            continue;
        }
        // `scheme://name:pass/word@host`, but not `scheme://host:80/x@y`, and
        // not the colon of another address behind this one.
        let port = &glyphs[name_end + 1..host_end];
        let is_port = (1..=5).contains(&port.len()) && port.iter().all(|glyph| glyph.c.is_ascii_digit());
        if is_port || name_end == start || behind_scheme(glyphs, name_end).is_some() {
            continue;
        }
        if let Some(at) = marks.last_at_sign(name_end + 1, end) {
            found.push(name_end + 1..at);
        }
    }
}

/// Whether an account's name is a key or token, not a name.
fn is_key(name: &[Glyph]) -> bool {
    let is = |kind: fn(&char) -> bool| name.iter().any(|glyph| kind(&glyph.c));
    name.len() >= 20 && is(char::is_ascii_digit) && is(char::is_ascii_alphabetic) && name.iter().all(|glyph| glyph.c.is_ascii_alphanumeric() || matches!(glyph.c, '_' | '-'))
}

/// What stands before a `name:...` that is no account.
const NOT_ACCOUNTS: &[&str] = &["mailto", "sip", "sips", "xmpp", "acct", "tel", "to", "from", "cc", "bcc", "sender"];

fn ends_a_name(c: char) -> bool {
    c.is_whitespace() || c.is_control() || matches!(c, ':' | '/' | '\\' | '@' | '?' | '&' | '=' | ',' | ';' | '"' | '\'' | '`' | '<' | '>' | '(' | ')' | '{' | '}' | '[' | ']' | '|')
}

/// `name:password@host`, as `curl` and `wget` take it without a scheme.
fn without_scheme(glyphs: &[Glyph], marks: &Marks, found: &mut Vec<Range<usize>>) {
    let mut host_end = Next::default();
    let mut name_start = 0;
    let mut start = 0;
    while start < glyphs.len() {
        let c = glyphs[start].c;
        if c != ':' {
            if ends_a_name(c) {
                name_start = start + 1;
            }
            start += 1;
            continue;
        }
        let (name, colon) = (name_start..start, start);
        start += 1;
        name_start = start;
        let before = name.start.checked_sub(1).map(|at| glyphs[at].c);
        // The host part of an address with a scheme is not read here.
        if name.is_empty() || behind_scheme(glyphs, colon).is_some() || before == Some('@') || (before.is_some_and(is_slash) && name.start >= 3 && is_slash(glyphs[name.start - 2].c) && glyphs[name.start - 3].c == ':') {
            continue;
        }
        if name.len() <= 6 {
            let word: String = glyphs[name].iter().map(|glyph| glyph.c.to_ascii_lowercase()).collect();
            if NOT_ACCOUNTS.contains(&word.as_str()) {
                continue;
            }
        }
        let end = host_end.from(glyphs, colon + 1, glyphs[colon].coded, |c| matches!(c, '/' | '?' | '#' | '"' | '\'' | '`' | '\\')).min(marks.word[colon]);
        let Some(at) = marks.last_at_sign(colon + 1, end) else {
            continue;
        };
        let host: String = glyphs[at + 1..glyphs.len().min(at + 8)].iter().map(|glyph| glyph.c.to_ascii_lowercase()).collect();
        // An image's name, version and digest.
        if host.is_empty() || host.starts_with("sha256:") || host.starts_with("sha512:") || !host.starts_with(|c: char| c.is_alphanumeric() || "[$".contains(c)) {
            continue;
        }
        found.push(colon + 1..at);
        // What was found is not read again: the text stays linear.
        start = at;
        name_start = at + 1;
    }
}

/// `-u name:password`, `--user=name:password`, `--password=...`.
fn options(glyphs: &[Glyph], marks: &Marks, found: &mut Vec<Range<usize>>) {
    let (mut colons, mut blanks) = (Next::default(), Next::default());
    let mut at = 0;
    while at < glyphs.len() {
        let opens = glyphs[at].c == '-' && (at == 0 || !(glyphs[at - 1].c.is_alphanumeric() || matches!(glyphs[at - 1].c, '-' | '_' | '.' | '/')));
        if !opens {
            at += 1;
            continue;
        }
        let name_at = at;
        let mut name = String::new();
        while at < glyphs.len() && (glyphs[at].c.is_ascii_alphanumeric() || matches!(glyphs[at].c, '-' | '_')) {
            name.push(glyphs[at].c);
            at += 1;
        }
        let long = name.starts_with("--");
        let lower = name.trim_start_matches('-').to_ascii_lowercase();
        let user = if long { lower == "user" || lower == "proxy-user" } else { (2..=8).contains(&name.len()) && name.ends_with(['u', 'U']) };
        let password = long && names_a_secret(&lower, false);
        // `-uname:password`
        let joined = !long && !user && name.len() > 2 && name.starts_with(['-']) && matches!(name.as_bytes()[1], b'u' | b'U');
        if !(user || password || joined) {
            continue;
        }
        let mut value = if joined { name_at + 2 } else { at };
        if !joined {
            let mut gap = 0;
            while value < glyphs.len() && (matches!(glyphs[value].c, ' ' | '\t') || (gap == 0 && glyphs[value].c == '=')) {
                value += 1;
                gap += 1;
            }
            if gap == 0 && !glyphs.get(value).is_some_and(|glyph| QUOTES.contains(&glyph.c)) {
                continue;
            }
        }
        if glyphs.get(value).is_some_and(|glyph| QUOTES.contains(&glyph.c)) {
            value += 1;
        }
        let quoted = QUOTES.contains(&glyphs[value.saturating_sub(1)].c);
        let mut end = marks.end(glyphs, value).max(value);
        if !quoted && value > 0 {
            // A command that is coded as a whole has coded blanks.
            end = end.min(blanks.from(glyphs, value, glyphs[value - 1].coded, char::is_whitespace));
        }
        let colon = colons.from(glyphs, value, u8::MAX, |c| c == ':');
        if password {
            found.push(value..end);
        } else if colon < end {
            let name = &glyphs[value..glyphs.len().min(colon)];
            // `date -u +%H:%M`, a browser's name (`-U "Mozilla/5.0 (...; rv:1)"`), an address.
            if !name.is_empty() && !name.iter().any(|glyph| glyph.c.is_whitespace() || matches!(glyph.c, '+' | '/' | '(')) && behind_scheme(glyphs, colon).is_none() {
                found.push(colon + 1..end);
            }
        }
        at = at.max(value);
    }
}

/// Names of a password in other languages and on devices.
const PASSWORD_NAMES: &[&str] = &["pw", "psw", "pswd", "pasw", "loginpas", "passwort", "contrasena", "senha", "parola", "jsessionid", "phpsessid"];
/// Names that say so only in the query of an address.
const QUERY_NAMES: &[&str] = &["key", "auth", "sig", "signature", "sid", "sessid", "sessionid"];
/// What every name of a secret ends with, for the search.
pub const NAME_ENDINGS: &[&str] = &[
    "pass", "passwd", "pwd", "password", "passwords", "passphrase", "pw", "psw", "pswd", "pasw", "pas", "passwort", "contrasena", "senha", "parola", "key", "token", "secret", "authorization", "cookie", "cookies", "jwt", "bearer", "auth", "sig",
    "signature", "sid", "sessid", "sessionid", "_b64",
];
/// Whose password a `p=` beside one of these is.
const ACCOUNT_NAMES: &[&str] = &["u", "usr", "user", "username", "uname", "login", "loginuse", "account"];

/// Whether what stands behind this name of a parameter, a variable or a long
/// option is a password, a key or a token. The one list for all of them.
fn names_a_secret(name: &str, in_query: bool) -> bool {
    // `user[password]`, `password[]`
    let inner = name.trim_end_matches([']', '[']);
    let name = inner.rsplit(['[', '.']).next().unwrap_or(inner).trim_start_matches('-');
    let lower = name.to_ascii_lowercase().replace('-', "_");
    is_secret_key(&lower) || is_secret_key(&words(name)) || is_access_name(name) || PASSWORD_NAMES.contains(&lower.as_str()) || (in_query && QUERY_NAMES.iter().any(|known| lower == *known || lower.strip_suffix(known).is_some_and(|rest| rest.ends_with('_'))))
}

/// `password=...`: a parameter of an address, a variable of a shell, a form.
fn parameters(glyphs: &[Glyph], marks: &Marks, found: &mut Vec<Range<usize>>) {
    let (mut in_query, mut scheme, mut name_start) = (false, false, 0);
    let mut value_end = Next::default();
    // `p=` in a query, and whether the query names an account.
    let (mut short, mut account) = (Vec::new(), false);
    for at in 0..=glyphs.len() {
        let Some(glyph) = glyphs.get(at).filter(|glyph| !glyph.ends_word()) else {
            if account {
                found.append(&mut short);
            }
            short.clear();
            (in_query, scheme, account, name_start) = (false, false, false, at + 1);
            continue;
        };
        let c = glyph.c;
        if c == ':' && behind_scheme(glyphs, at).is_some() {
            scheme = true;
            name_start = at + 1;
        } else if c == '?' {
            in_query = true;
            name_start = at + 1;
        } else if (c == '=' || (c == ':' && in_query)) && name_start < at {
            let name: String = glyphs[name_start.max(at.saturating_sub(64))..at].iter().map(|glyph| glyph.c).collect();
            name_start = at + 1;
            let lower = name.to_ascii_lowercase();
            account = account || (in_query && ACCOUNT_NAMES.contains(&lower.as_str()));
            // `[ $PASSWORD == x ]`
            if glyphs.get(at + 1).is_some_and(|next| next.c == '=') || !(names_a_secret(&name, in_query) || (in_query && lower == "p")) {
                continue;
            }
            // `PASSWORD="two words"`
            let opened = !in_query && glyphs.get(at + 1).is_some_and(|next| QUOTES.contains(&next.c));
            let value = if opened {
                at + 2..marks.end(glyphs, at + 2)
            } else {
                at + 1..value_end.from(glyphs, at + 1, glyph.coded, |c| matches!(c, '&' | '"' | '\'' | '`' | '#')).min(marks.word[at])
            };
            // `/events?key=192.0.2.1` is a page about an address.
            if lower == "key" && !scheme && is_address(&glyphs[value.clone()]) {
                continue;
            }
            if lower == "p" {
                short.push(value);
            } else {
                found.push(value);
            }
        } else if !(c.is_alphanumeric() || matches!(c, '-' | '_' | '.' | '[' | ']')) {
            name_start = at + 1;
        }
    }
}

fn is_address(glyphs: &[Glyph]) -> bool {
    glyphs.len() <= 45 && glyphs.iter().map(|glyph| glyph.c).collect::<String>().parse::<std::net::IpAddr>().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `CLIENT` is a name put in here so that no scanner reads the test data as a
    /// real login.
    fn typed(text: &str) -> String {
        text.replace("CLIENT", &["cu", "rl"].concat())
    }

    /// Password parts are written `PW`; what is shown has the marker there.
    fn shown(text: &str) -> String {
        without(text).unwrap_or_else(|| text.to_string())
    }

    #[test]
    fn only_the_password_of_a_typed_address_is_taken_out() {
        for (typed, wanted) in [
            ("wget http://u1:PW@h1.example/x.sh", "wget http://u1:[redacted]@h1.example/x.sh"),
            ("CLIENT -O FTP://u1:PW@h1.example:2121/a;chmod +x a", "CLIENT -O FTP://u1:[redacted]@h1.example:2121/a;chmod +x a"),
            ("ftp://u1:PW@PW@h1.example/", "ftp://u1:[redacted]@h1.example/"),
            ("http://u1:PW%40PW@h1.example/", "http://u1:[redacted]@h1.example/"),
            ("http://u1%3APW%40h1.example/", "http://u1%3A[redacted]%40h1.example/"),
            ("http://:PW@h1.example/", "http://:[redacted]@h1.example/"),
            // An unescaped end of the host part in the password.
            ("http://u1:PW/x@h1.example/", "http://u1:[redacted]@h1.example/"),
            ("http://u1:PW?x@h1.example/", "http://u1:[redacted]@h1.example/"),
            ("http://u1:PW#x@h1.example/", "http://u1:[redacted]@h1.example/"),
            ("http://u1:80%2FPW@h1.example/", "http://u1:[redacted]@h1.example/"),
            // An address inside another, in its query and coded.
            ("http://192.0.2.1/r?u=http://u1:PW@h3.example/", "http://192.0.2.1/r?u=http://u1:[redacted]@h3.example/"),
            ("http://192.0.2.1/r?u=http%3A%2F%2Fu1%3APW%40h3.example%2F", "http://192.0.2.1/r?u=http%3A%2F%2Fu1%3A[redacted]%40h3.example%2F"),
            ("http://192.0.2.1/r?u=http%253A%252F%252Fu1%253APW%2540192.0.2.3", "http://192.0.2.1/r?u=http%253A%252F%252Fu1%253A[redacted]%2540192.0.2.3"),
            // No scheme in front, one later.
            ("u1:PW@h1.example/a?next=http://192.0.2.2/", "u1:[redacted]@h1.example/a?next=http://192.0.2.2/"),
            ("wget u1:PW@evil.example/x", "wget u1:[redacted]@evil.example/x"),
            // A second address after a tab, a comma or a line break.
            ("http://192.0.2.1/\thttp://u1:PW@h2.example/", "http://192.0.2.1/\thttp://u1:[redacted]@h2.example/"),
            ("http://192.0.2.1/,http://u1:PW@h2.example/", "http://192.0.2.1/,http://u1:[redacted]@h2.example/"),
            ("http://192.0.2.1/\nhttp://u1:PW@h2.example/", "http://192.0.2.1/\nhttp://u1:[redacted]@h2.example/"),
            ("http://u1:PW@a.example/ http://u2:PW@b.example/", "http://u1:[redacted]@a.example/ http://u2:[redacted]@b.example/"),
            // As the shell and JSON write them.
            ("wget \"http://u1:PW PW@h1.example/\" -O x", "wget \"http://u1:[redacted]@h1.example/\" -O x"),
            ("wget http://u1:PW\\ PW@h1.example/", "wget http://u1:[redacted]@h1.example/"),
            (r#"{"url":"http:\/\/u1:PW@h1.example\/x"}"#, r#"{"url":"http:\/\/u1:[redacted]@h1.example\/x"}"#),
            (r#"{"url":"http://u1:PW\u0040192.0.2.1/x"}"#, r#"{"url":"http://u1:[redacted]\u0040192.0.2.1/x"}"#),
            ("CLIENT http:/u1:PW@h1.example/", "CLIENT http:/u1:[redacted]@h1.example/"),
            ("sip:100:PW@h1.example", "sip:100:[redacted]@h1.example"),
            // A coded blank, and a password quoted by itself.
            ("http://u1:PW%20PW@h1.example/", "http://u1:[redacted]@h1.example/"),
            ("wget \"http://u1:PW\"PW@h1.example/", "wget \"http://u1:[redacted]@h1.example/"),
            ("/x?cmd=CLIENT%20-u%20u1%3APW%20http%3A%2F%2F192.0.2.1", "/x?cmd=CLIENT%20-u%20u1%3A[redacted]%20http%3A%2F%2F192.0.2.1"),
            // Options.
            ("CLIENT -u u1:PW http://192.0.2.1/", "CLIENT -u u1:[redacted] http://192.0.2.1/"),
            ("CLIENT -sku 'u1:PW PW' http://192.0.2.1/", "CLIENT -sku 'u1:[redacted]' http://192.0.2.1/"),
            ("CLIENT -uu1:PW http://192.0.2.1/", "CLIENT -uu1:[redacted] http://192.0.2.1/"),
            ("CLIENT --user u1:PW http://192.0.2.1/", "CLIENT --user u1:[redacted] http://192.0.2.1/"),
            ("CLIENT --proxy-user=\"u1:PW\" http://192.0.2.1/", "CLIENT --proxy-user=\"u1:[redacted]\" http://192.0.2.1/"),
            ("wget --user=u1 --password=PW http://192.0.2.1/", "wget --user=u1 --password=[redacted] http://192.0.2.1/"),
            ("wget --http-password PW http://192.0.2.1/", "wget --http-password [redacted] http://192.0.2.1/"),
            // Parameters.
            ("http://192.0.2.1/a?key=PW&n=1", "http://192.0.2.1/a?key=[redacted]&n=1"),
            ("http://192.0.2.1/a?n=1&Password=PW", "http://192.0.2.1/a?n=1&Password=[redacted]"),
            ("http://192.0.2.1/a?n=1&access_token=PW#x", "http://192.0.2.1/a?n=1&access_token=[redacted]#x"),
            // A name in mixed case is read word by word.
            ("http://192.0.2.1/a?accessToken=PW&n=1", "http://192.0.2.1/a?accessToken=[redacted]&n=1"),
            ("http://192.0.2.1/a?apiKey=PW", "http://192.0.2.1/a?apiKey=[redacted]"),
            ("/login?userPass=PW", "/login?userPass=[redacted]"),
            ("/login?user=a&password=PW", "/login?user=a&password=[redacted]"),
            // Without a scheme, and names of other systems.
            ("/a?token=PW&n=1", "/a?token=[redacted]&n=1"),
            ("/a?key=PW", "/a?key=[redacted]"),
            ("/a?user[password]=PW&password[]=PW", "/a?user[password]=[redacted]&password[]=[redacted]"),
            ("/a?loginuse=u1&loginpas=PW", "/a?loginuse=u1&loginpas=[redacted]"),
            ("/a?u=u1&p=PW", "/a?u=u1&p=[redacted]"),
            ("/a?password:PW", "/a?password:[redacted]"),
            ("/a;jsessionid=PW", "/a;jsessionid=[redacted]"),
            ("/a#access_token=PW", "/a#access_token=[redacted]"),
            ("CLIENT -d 'user=u1&password=PW' h1.example", "CLIENT -d 'user=u1&password=[redacted]' h1.example"),
            ("export PGPASSWORD=PW; psql", "export PGPASSWORD=[redacted] psql"),
            ("DB_PASS=\"PW PW\" mysql", "DB_PASS=\"[redacted]\" mysql"),
            ("wget --token PW --cookie=PW h1.example", "wget --token [redacted] --cookie=[redacted] h1.example"),
            // Rare spellings of an address.
            ("//u1:PW@h1.example/", "//u1:[redacted]@h1.example/"),
            ("u1&#58;PW&#x40;h1.example", "u1&#58;[redacted]&#x40;h1.example"),
            ("http://u1:PW&commat;h1.example/", "http://u1:[redacted]&commat;h1.example/"),
            ("http://u1：PW＠h1.example/", "http://u1：[redacted]＠h1.example/"),
            ("git clone https://PW34567890abcdefghij@h1.example/a", "git clone https://[redacted]@h1.example/a"),
            // Commands.
            ("echo \"root:PW\"|chpasswd|bash", "echo \"root:[redacted]\"|chpasswd|bash"),
            ("echo root:PW | /usr/sbin/chpasswd", "echo root:[redacted] | /usr/sbin/chpasswd"),
            ("echo -e \"PW\\nPW;\\nPW\"|passwd|bash", "echo -e \"[redacted]\"|passwd|bash"),
            ("cd /tmp; echo PW | sudo -S id; ls", "cd /tmp; echo [redacted] | sudo -S id; ls"),
            ("bash -c \"echo 'u1:PW' | chpasswd\"", "bash -c \"echo 'u1:[redacted]' | chpasswd\""),
            ("chpasswd <<< \"root:PW\"", "chpasswd <<< \"root:[redacted]\""),
            ("sshpass -p 'PW PW' ssh u1@h1.example", "sshpass -p '[redacted]' ssh u1@h1.example"),
            ("sudo sshpass -pPW mysql -uroot -pPW a", "sudo sshpass -p[redacted] mysql -uroot -p[redacted] a"),
            ("redis-cli -h h1.example -a PW info", "redis-cli -h h1.example -a [redacted] info"),
            ("unzip -P PW a.zip && 7z x -pPW b.7z", "unzip -P [redacted] a.zip && 7z x -p[redacted] b.7z"),
            ("openssl enc -k PW -in a; openssl rsa -passin pass:PW", "openssl enc -k [redacted] -in a; openssl rsa -passin pass:[redacted]"),
            ("htpasswd -cb /etc/a u1 PW", "htpasswd -cb /etc/a u1 [redacted]"),
            ("useradd -m -p PW u1", "useradd -m -p [redacted] u1"),
            ("lftp -u u1,PW h1.example", "lftp -u u1,[redacted] h1.example"),
            ("smbclient //h1.example/a -U u1%PW -c ls", "smbclient //h1.example/a -U u1%[redacted] -c ls"),
            ("net user u1 PW /add", "net user u1 [redacted] /add"),
            ("net use x: \\\\h1.example\\a PW /user:u1", "net use x: \\\\h1.example\\a [redacted] /user:u1"),
            // Headers and lines of a protocol.
            ("CLIENT -H \"Authorization: Basic PW\" h1.example", "CLIENT -H \"Authorization: Basic [redacted]\" h1.example"),
            ("CLIENT -H 'Cookie: a=PW; b=PW' h1.example", "CLIENT -H 'Cookie: [redacted]' h1.example"),
            ("Authorization: Bearer PW", "Authorization: Bearer [redacted]"),
            ("Cookie: a=PW; b=PW\r\nHost: h1.example", "Cookie: [redacted]\r\nHost: h1.example"),
            ("{\"user\": \"u1\", \"password\": \"PW\", \"n\": 1}", "{\"user\": \"u1\", \"password\": \"[redacted]\", \"n\": 1}"),
            ("USER u1\r\nPASS PW\r\n", "USER u1\r\nPASS [redacted]\r\n"),
            ("CMD: PASS PW", "CMD: PASS [redacted]"),
            ("AUTH PLAIN PW", "AUTH PLAIN [redacted]"),
            ("a1 LOGIN u1 PW", "a1 LOGIN u1 [redacted]"),
        ] {
            let (typed, wanted) = (self::typed(typed), self::typed(wanted));
            assert_eq!(shown(&typed), wanted, "{typed}");
            assert!(!shown(&typed).contains("PW"), "{typed}");
            assert_eq!(without(&wanted), None, "shown a second time: {wanted}");
        }
    }

    #[test]
    fn everything_else_is_shown_as_it_was_typed() {
        for text in [
            "", "root", "wget http://192.0.2.1/x.sh", "http://192.0.2.1:8080/a?mail=me@example.org", "http://[2001:db8::1]:80/a@b", "http://u1@h1.example/",
            "ssh root@h1.example", "scp x root@h1.example:/tmp/x", "git clone git@example.org:a/b.git", "mail me@example.org", "mailto:me@example.org",
            "sip:100@h1.example", "<sip:100@h1.example:5060>", "RCPT TO:me@example.org", "date -u +%H:%M:%S", "ps -u root", "id -u", "12:30:45", "2026-12-28T00:15:05Z",
            "ghcr.io/a/b:1.2@sha256:0011", "/events?key=192.0.2.1", "a=1&b=2", "/x?token_type=bearer", "-----BEGIN KEY-----", "wget -U \"Mozilla/5.0 (X11; rv:109.0) Gecko\" http://192.0.2.1/",
            "http://192.0.2.1/a?monkey=1", "http://u1:[redacted]@h1.example/", "echo a: b@c",
            "cat /etc/passwd | grep root", "echo hello | base64 -d", "echo ok > /tmp/a; passwd", "mysql -h h1.example -u root -p", "mysql --port 3306", "ssh -p 22 u1@h1.example", "mkdir -p /tmp/a", "unzip a.zip -d /tmp",
            "Password must be longer", "Password: ", "AUTH TLS", "Pass rate 90%", "auth failed", "failed LOGIN from 192.0.2.1", "netstat -anp", "net user", "sudo -s", "su - root", "/a?p=12", "/a?page=2&code=404", "if [ $TOKEN == x ]",
            "Tom &amp; Co", "http://u1@h1.example/a?b=c", "{\"password\": null}", "//192.0.2.1/a", "https://h1.example/a//b", "a key: none", "Cookies are not set", "curl -o a -L http://192.0.2.1/", "zip -r a.zip b",
        ] {
            assert_eq!(without(text), None, "{text}");
        }
        // A colon behind the host is a port to every client, and what follows a path.
        assert_eq!(without("http://u1:80/x@h1.example/"), None);
    }

    #[test]
    fn coded_text_and_terminals_are_read_through() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let coded = STANDARD.encode(b"\xffGET http://u1:PW@h1.example/ HTTP/1.1\r\n\x80");
        assert_eq!(STANDARD.decode(without_in_base64(&coded).unwrap()).unwrap(), b"\xffGET http://u1:[redacted]@h1.example/ HTTP/1.1\r\n\x80");
        assert_eq!(without_in_base64(&STANDARD.encode(b"GET / HTTP/1.1")), None);
        assert_eq!(without_in_base64("no base64 at all"), None);

        let mut stream = b"$ \x1b[4hwget http://u1:P\x1b[4lW\x08\x1b[KW@h1.example/\xe9\r\n$ ".to_vec();
        let length = stream.len();
        assert!(blank_terminal(&mut stream));
        assert_eq!(stream.len(), length);
        assert!(stream.starts_with(b"$ \x1b[4hwget http://u1:*") && stream.ends_with(b"*@h1.example/\xe9\r\n$ "));
        assert!(!stream.contains(&b'P') && !stream.contains(&b'W'));
        assert!(!blank_terminal(&mut b"$ wget http://192.0.2.1/\r\n".to_vec()));

        assert_eq!(without_in_markup("<style>a{color:red}@media x{}</style> http://u1:PW@h1.example/").unwrap(), "<style>a{color:red}@media x{}</style> http://u1:[redacted]@h1.example/");
    }

    /// The text is an attacker's: no length of it may cost more than its length.
    #[test]
    fn long_texts_stay_cheap() {
        let started = std::time::Instant::now();
        for part in ["a://", "a:b", "a:/", "u:p@", "http://u:p", "%2525", "-u a:", "-u=", "--password=", "?a%26key=", "%26key=", "a:b'", "-u%20a", "?key=", "\"'`", "a:b/", "\\ ", "://@:", "echo a|", "passwd ", "echo a|su ", "\"a: ", "cookie: ", "\"key\":", "p=", "mysql -p", "net use ", "&#64;", "htpasswd -b ", "sudo -S <<<"] {
            let text = part.repeat(100_000 / part.len());
            shown(&text);
        }
        // Megabytes, in lines and in one.
        let address = "\nwget http://u1:PW@h1.example/ ";
        for filler in ["a line of a log\n", "one line of 80% nothing "] {
            let text = format!("{}{address}{}", filler.repeat(1 << 20 >> 4), filler.repeat(1 << 20 >> 4));
            assert!(!shown(&text).contains("PW"));
        }
        let far = "x".repeat(PIECE - 12);
        assert!(!shown(&format!("%{far}http://u1:PW@h1.example/")).contains("PW"));
        assert!(started.elapsed() < std::time::Duration::from_secs(40), "{:?}", started.elapsed());
    }
}
