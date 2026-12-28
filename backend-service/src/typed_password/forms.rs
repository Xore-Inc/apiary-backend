//! The commands, headers and lines of a protocol that carry a password in a
//! place of their own: `echo root:P | chpasswd`, `sshpass -p P`,
//! `Authorization: Basic ...`, `PASS P`.
//!
//! This is a list, so it is never complete: what is not on it, a password in a
//! shell variable, in a file or in a command coded as a whole stays readable.
//!
//! One pass over the words of a line; what the words before said is kept in
//! [`Line`], so nothing is looked at twice.

use std::ops::Range;

use super::{Glyph, Marks, QUOTES};
use crate::credential_view::{is_access_name, is_secret_key};

/// Where an option keeps the password.
#[derive(Clone, Copy, PartialEq)]
enum Place {
    /// The next word.
    Next,
    /// The rest of the same word, and nothing when there is no rest.
    Joined,
    /// Joined when there is a rest, else the next word.
    Either,
    /// `-U name%P`, `-u name,P`: behind that character.
    Behind(char),
}
use Place::{Behind, Either, Joined, Next};

/// Commands, the option each takes a password with, and where it stands. The
/// search leaves out every line that names one of them beside an option.
const COMMANDS: &[(&[&str], &str, Place)] = &[
    (&["sshpass"], "-p", Either),
    (&["mysql", "mysqldump", "mysqladmin", "mysqlshow", "mysqlimport", "mariadb", "mariadb-dump", "mariadb-admin"], "-p", Joined),
    (&["redis-cli", "valkey-cli"], "-a", Either),
    (&["zip", "unzip"], "-P", Either),
    (&["7z", "7za", "7zr", "rar", "unrar"], "-p", Joined),
    (&["openssl"], "-k", Next),
    (&["openssl"], "-K", Next),
    (&["useradd", "usermod", "adduser"], "-p", Either),
    (&["ftpget", "ftpput"], "-p", Either),
    (&["lftp"], "-u", Behind(',')),
    (&["smbclient", "smbget", "rpcclient", "net"], "-U", Behind('%')),
    (&["plink", "pscp", "psftp"], "-pw", Next),
    (&["ldapsearch", "ldapadd", "ldapmodify", "ldapdelete", "ldapwhoami"], "-w", Either),
    (&["mosquitto_pub", "mosquitto_sub", "sqlcmd"], "-P", Either),
    (&["mongo", "mongosh", "mongodump", "rdesktop", "hydra", "medusa"], "-p", Either),
    (&["xfreerdp", "xfreerdp3", "wfreerdp"], "/p:", Joined),
    (&["curl"], "-b", Next),
];

/// Commands that read a password from what is piped into them.
const READERS: &[&str] = &["passwd", "chpasswd", "smbpasswd", "su", "sudo"];
const WRITERS: &[&str] = &["echo", "printf"];

/// The names above, for the search.
pub fn command_words() -> Vec<&'static str> {
    let mut words: Vec<&str> = COMMANDS.iter().flat_map(|(names, _, _)| names.iter().copied()).chain(["htpasswd"]).collect();
    words.sort_unstable();
    words.dedup();
    words
}

/// Headers whose value lets somebody in.
const HEADERS: &[&str] = &["authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "api-key", "x-auth-token", "x-access-token"];
/// What stands before the secret part of such a header, or of `AUTH`.
const WAYS: &[&str] = &["basic", "bearer", "digest", "token", "negotiate", "ntlm", "plain", "login", "cram-md5", "xoauth2", "oauthbearer"];

/// What the words of a line said so far.
#[derive(Default)]
struct Line {
    /// Words since the line began.
    words: usize,
    /// Which rows of [`COMMANDS`] were named since the last separator.
    named: u32,
    net: Net,
    htpasswd: Option<bool>,
    last_word: Range<usize>,
    /// The next word is a password; `Behind` when only its end is.
    next: Option<Option<char>>,
    /// What `echo` wrote, and whether a pipe followed.
    written: Option<usize>,
    piped: bool,
    /// Where `sudo` stands.
    sudo: Option<usize>,
    /// A command that reads a password was named; `chpasswd` reads `name:P`.
    reader: Option<bool>,
    imap: bool,
}

#[derive(Default, PartialEq)]
enum Net {
    #[default]
    No,
    Named,
    Share,
    Account(u8),
}

fn lower(glyphs: &[Glyph]) -> String {
    glyphs.iter().map(|glyph| glyph.c.to_ascii_lowercase()).collect()
}

fn is_blank(glyph: &Glyph) -> bool {
    glyph.c.is_whitespace() || glyph.c.is_control()
}

fn separates(c: char) -> bool {
    matches!(c, '|' | ';' | '&' | '(' | ')')
}

/// Without the blanks, pipes and quotes at its end.
fn trimmed(glyphs: &[Glyph], mut range: Range<usize>) -> Range<usize> {
    while range.end > range.start && (is_blank(&glyphs[range.end - 1]) || glyphs[range.end - 1].c == '|' || QUOTES.contains(&glyphs[range.end - 1].c)) {
        range.end -= 1;
    }
    while range.start < range.end && (is_blank(&glyphs[range.start]) || QUOTES.contains(&glyphs[range.start].c)) {
        range.start += 1;
    }
    range
}

fn behind(glyphs: &[Glyph], range: Range<usize>, mark: char) -> Option<Range<usize>> {
    let at = glyphs[range.clone()].iter().position(|glyph| glyph.c == mark)?;
    Some(range.start + at + 1..range.end)
}

pub(super) fn commands(glyphs: &[Glyph], marks: &Marks, found: &mut Vec<Range<usize>>) {
    let mut line = Line::default();
    let mut at = 0;
    while at < glyphs.len() {
        let c = glyphs[at].c;
        if separates(c) {
            let written = line.written;
            line.close(found);
            let chained = glyphs.get(at + 1).is_some_and(|next| next.c == c);
            line = Line { words: line.words.max(1), ..Line::default() };
            if c == '|' && !chained {
                (line.written, line.piped) = (written, true);
            }
            at += if chained { 2 } else { 1 };
            continue;
        }
        if is_blank(&glyphs[at]) || QUOTES.contains(&c) || matches!(c, '<' | '>') {
            // `passwd <<< P`
            if c == '<' && line.reader.is_some() && glyphs[at..].iter().take(3).filter(|glyph| glyph.c == '<').count() == 3 {
                line.next = Some(line.reader.filter(|pair| *pair).map(|_| ':'));
                at += 2;
            }
            at += 1;
            continue;
        }
        let quoted = at > 0 && QUOTES.contains(&glyphs[at - 1].c);
        let whole = marks.end(glyphs, at).max(at + 1);
        if let Some(mark) = line.next.take() {
            found.extend(match mark {
                Some(mark) => behind(glyphs, at..whole, mark),
                None => Some(at..whole),
            });
            at = whole;
            continue;
        }
        // What is written is read as one, quotes and all.
        let end = if quoted && line.written.is_some() && !line.piped {
            whole
        } else {
            at + glyphs[at..].iter().position(|glyph| is_blank(glyph) || separates(glyph.c) || QUOTES.contains(&glyph.c) || matches!(glyph.c, '<' | '>')).unwrap_or(glyphs.len() - at)
        };
        line.word(glyphs, marks, at..end, found);
        at = end;
    }
    line.close(found);
}

impl Line {
    fn word(&mut self, glyphs: &[Glyph], marks: &Marks, word: Range<usize>, found: &mut Vec<Range<usize>>) {
        let typed: String = glyphs[word.clone()].iter().map(|glyph| glyph.c).collect();
        // `CMD: PASS P`: a sensor's label in front is no word of the line.
        if self.words == 0 && typed.ends_with(':') {
            return;
        }
        self.words += 1;
        self.protocol(glyphs, marks, &word, &typed, found);
        if typed.starts_with(['-', '/']) && self.option(glyphs, &word, &typed, found) {
            return;
        }
        // `openssl ... -passin pass:P`
        if typed.starts_with("pass:") && self.has("openssl") {
            found.push(word.start + 5..word.end);
        }
        let name = typed.rsplit('/').next().unwrap_or_default().trim_end_matches(".exe").to_ascii_lowercase();
        // `/etc/passwd` is a file.
        let runs = !typed.contains('/') || typed.contains("bin/");
        match self.net {
            Net::Share if !typed.starts_with(['\\', '*']) && !typed.ends_with(':') => found.push(word.clone()),
            Net::Account(0) => self.net = Net::Account(1),
            Net::Account(1) if typed != "*" => {
                found.push(word.clone());
                self.net = Net::No;
            }
            Net::Named => {
                self.net = match name.as_str() {
                    "use" => Net::Share,
                    "user" => Net::Account(0),
                    _ => Net::No,
                }
            }
            _ => {}
        }
        if runs {
            if matches!(name.as_str(), "net" | "net1") {
                self.net = Net::Named;
            }
            for (n, (names, _, _)) in COMMANDS.iter().enumerate() {
                if names.contains(&name.as_str()) {
                    self.named |= 1 << n;
                }
            }
            if name == "htpasswd" {
                self.htpasswd = Some(false);
            }
            if WRITERS.contains(&name.as_str()) && !self.piped {
                self.written = Some(word.end);
            }
            if READERS.contains(&name.as_str()) {
                if name == "sudo" {
                    self.sudo = Some(word.start);
                } else {
                    self.read(glyphs, word.start, name == "chpasswd", found);
                }
            }
        }
        self.last_word = word;
    }

    fn has(&self, name: &str) -> bool {
        COMMANDS.iter().enumerate().any(|(n, (names, _, _))| self.named & (1 << n) != 0 && names.contains(&name))
    }

    /// A command that reads a password is named at `at`: what was piped to it is one.
    fn read(&mut self, glyphs: &[Glyph], at: usize, pairs: bool, found: &mut Vec<Range<usize>>) {
        self.reader = Some(pairs);
        let Some(from) = self.written.filter(|_| self.piped) else { return };
        self.written = None;
        let mut range = trimmed(glyphs, from..at);
        // `echo -e`, `echo -n`
        while range.start < range.end && glyphs[range.start].c == '-' {
            let option = glyphs[range.clone()].iter().position(is_blank).unwrap_or(range.len());
            if option > 4 {
                break;
            }
            range = trimmed(glyphs, range.start + option..range.end);
        }
        // More than one pair: all of it behind the first name.
        found.push(if pairs { behind(glyphs, range.clone(), ':').unwrap_or(range) } else { range });
    }

    /// Whether the word is an option that is dealt with.
    fn option(&mut self, glyphs: &[Glyph], word: &Range<usize>, typed: &str, found: &mut Vec<Range<usize>>) -> bool {
        let short = typed.starts_with('-') && !typed.starts_with("--");
        if let Some(sudo) = self.sudo.filter(|_| short && typed.contains('S')) {
            self.read(glyphs, sudo, false, found);
        }
        if short && self.htpasswd.is_some() && typed.contains('b') {
            self.htpasswd = Some(true);
        }
        let mut dealt = short || typed.starts_with("--");
        for (n, (_, option, place)) in COMMANDS.iter().enumerate() {
            if self.named & (1 << n) == 0 || !typed.starts_with(option) {
                continue;
            }
            dealt = true;
            let rest = word.start + option.len()..word.end;
            match (place, rest.is_empty()) {
                (Next | Either, true) => self.next = Some(None),
                (Behind(mark), true) => self.next = Some(Some(*mark)),
                (Joined | Either, false) => found.push(rest),
                (Behind(mark), false) => found.extend(behind(glyphs, rest, *mark)),
                (Next, false) | (Joined, true) => {}
            }
        }
        // `net use ... /user:name P` has its password before or after.
        dealt || self.net != Net::No
    }

    /// `PASS P`, `AUTH PLAIN P`, `a1 LOGIN name P`: a line of a protocol, as it
    /// is spelled there. Small letters are a sentence.
    fn protocol(&mut self, glyphs: &[Glyph], marks: &Marks, word: &Range<usize>, typed: &str, found: &mut Vec<Range<usize>>) {
        if self.imap && self.words == 4 {
            found.push(word.clone());
        }
        if self.words == 2 && typed == "LOGIN" && glyphs[self.last_word.clone()].iter().any(|glyph| glyph.c.is_ascii_digit()) {
            self.imap = true;
        }
        if self.words != 1 || !matches!(typed, "PASS" | "AUTH") {
            return;
        }
        let quoted = word.start > 0 && QUOTES.contains(&glyphs[word.start - 1].c);
        let end = if quoted { marks.end(glyphs, word.start).max(word.end) } else { glyphs.len() };
        let value = without_way(glyphs, trimmed(glyphs, word.end..end));
        // FTP's `AUTH TLS` names no password.
        if !matches!(lower(&glyphs[value.start..value.end.min(value.start + 4)]).as_str(), "tls" | "ssl" | "tls-" | "gssa") {
            found.push(value);
        }
    }

    fn close(&mut self, found: &mut Vec<Range<usize>>) {
        // `htpasswd -b file name P`
        if self.htpasswd == Some(true) {
            found.push(std::mem::take(&mut self.last_word));
        }
    }
}

/// `Basic P` is shown as `Basic`, then the marker.
fn without_way(glyphs: &[Glyph], value: Range<usize>) -> Range<usize> {
    let word = glyphs[value.clone()].iter().take(16).position(is_blank).map_or(value.end, |at| value.start + at);
    if word < value.end && WAYS.contains(&lower(&glyphs[value.start..word]).as_str()) {
        return trimmed(glyphs, word..value.end);
    }
    value
}

/// `Authorization: Basic P`, `Cookie: ...`, and `"password": "P"` as JSON has it.
pub(super) fn headers(glyphs: &[Glyph], marks: &Marks, found: &mut Vec<Range<usize>>) {
    let mut name_start = 0;
    let mut read_to = 0;
    for colon in 0..glyphs.len() {
        let c = glyphs[colon].c;
        if c != ':' {
            // A quote and blanks between the name and its colon are no new name.
            if !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_')) && !(QUOTES.contains(&c) && glyphs.get(colon + 1).is_some_and(|next| next.c == ':' || is_blank(next))) && !(is_blank(&glyphs[colon]) && glyphs.get(colon + 1).is_some_and(|next| next.c == ':')) {
                name_start = colon + 1;
            }
            continue;
        }
        let from = std::mem::replace(&mut name_start, colon + 1);
        let mut name_end = colon;
        while name_end > from && !(glyphs[name_end - 1].c.is_ascii_alphanumeric() || matches!(glyphs[name_end - 1].c, '-' | '_')) {
            name_end -= 1;
        }
        if colon < read_to || name_end == from || name_end - from > 64 {
            continue;
        }
        let typed: String = glyphs[from..name_end].iter().map(|glyph| glyph.c).collect();
        let header = HEADERS.contains(&typed.to_ascii_lowercase().as_str());
        let key = name_end < colon && QUOTES.contains(&glyphs[name_end].c) && (is_secret_key(&typed) || is_access_name(&typed));
        if !(header || key) {
            continue;
        }
        let gap = glyphs[colon + 1..].iter().take(8).take_while(|glyph| is_blank(glyph)).count();
        let mut value = colon + 1 + gap;
        let opened = glyphs.get(value).is_some_and(|glyph| QUOTES.contains(&glyph.c));
        let end = if opened {
            value += 1;
            marks.end(glyphs, value)
        } else if key {
            let end = glyphs[value.min(glyphs.len())..].iter().take(4096).position(|glyph| is_blank(glyph) || matches!(glyph.c, ',' | '}' | ']')).map_or(glyphs.len(), |at| value + at);
            // A list or an object is read by its own names.
            if glyphs.get(value).is_some_and(|glyph| matches!(glyph.c, '[' | '{')) || matches!(lower(&glyphs[value.min(end)..end.min(value + 6)]).as_str(), "null" | "true" | "false") {
                continue;
            }
            end
        } else if from > 0 && QUOTES.contains(&glyphs[from - 1].c) {
            marks.end(glyphs, from)
        } else if gap > 0 {
            glyphs.len()
        } else {
            marks.word[value.min(glyphs.len())]
        };
        if value < end {
            let range = without_way(glyphs, trimmed(glyphs, value..end));
            read_to = range.end;
            found.push(range);
        }
    }
}
