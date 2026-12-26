//! What a shell session did: only read the system, or more (APIARY#3478).
//!
//! A session that runs commands which only read information, moves no file and
//! tunnels nowhere is counted apart, and what its records say about the
//! visitor's intent is marked as lower confidence. The class says what the
//! session did and did not do, nothing about what the visitor concluded.
//!
//! The rule is an allow list on purpose: a command it does not know keeps the
//! session out of the class, so a new way of writing or running something is
//! never read as "only looked".

use serde::Serialize;
use serde_json::Value;

/// The session page and the counts use these as keys.
pub const RECONNAISSANCE_ONLY: &str = "reconnaissance_only";
pub const MORE_THAN_READING: &str = "more_than_reading";
pub const NOT_JUDGED: &str = "not_judged";

/// The one sensor whose sessions are shell sessions this rule can read.
pub const SHELL_SENSOR: &str = "cowrie";

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct SessionClass {
    pub class: &'static str,
    /// The class in words.
    pub label: &'static str,
    /// Why, to show beside the label.
    pub reason: &'static str,
    /// Empty unless the class lowers the confidence of the session's records.
    pub confidence_note: &'static str,
}

const READING_ONLY: SessionClass = SessionClass {
    class: RECONNAISSANCE_ONLY,
    label: "Reconnaissance only",
    reason: "Every command only read information. No file came or went, and no connection was forwarded.",
    confidence_note: "Lower confidence: the visitor looked around and used nothing, so these records say little about what was intended.",
};
const MORE: SessionClass = SessionClass {
    class: MORE_THAN_READING,
    label: "More than reconnaissance",
    reason: "A file was transferred, a connection was forwarded, or a command is not on the list of commands that only read.",
    confidence_note: "",
};
const SEVERAL: SessionClass = SessionClass {
    class: NOT_JUDGED,
    label: "Not judged",
    reason: "This id stands for several sessions.",
    confidence_note: "",
};
const INCOMPLETE: SessionClass = SessionClass {
    class: NOT_JUDGED,
    label: "Not judged",
    reason: "The session has more records than were read.",
    confidence_note: "",
};
const OPEN: SessionClass = SessionClass {
    class: NOT_JUDGED,
    label: "Not judged",
    reason: "No record says that the session ended.",
    confidence_note: "",
};

/// What one session's records show, gathered record by record.
#[derive(Clone, Debug, Default)]
pub struct Evidence {
    commands: bool,
    more: bool,
    ended: bool,
}

impl Evidence {
    /// One stored record, by its `_source`. Records of other sensors are
    /// ignored.
    pub fn add(&mut self, source: &Value) {
        if source["event"]["sensor"] != SHELL_SENSOR && source["honeypot"]["sensor"] != SHELL_SENSOR {
            return;
        }
        let event = source["honeypot"]["eventid"].as_str().unwrap_or("");
        match event {
            "cowrie.command.input" | "cowrie.command.failed" | "cowrie.command.success" => {
                let line = source["honeypot"]["input"].as_str().unwrap_or("");
                if !line.trim().is_empty() {
                    self.commands = true;
                    self.more |= !only_reads(line);
                }
            }
            "cowrie.session.closed" => self.ended = true,
            _ if event.starts_with("cowrie.session.file_") || event.starts_with("cowrie.direct-tcpip.") => {
                self.more = true;
            }
            _ => {}
        }
    }

    /// The session ran a command. A session without one has no class.
    pub fn has_commands(&self) -> bool {
        self.commands
    }

    /// `several`: the id covers more than one session. `complete`: every
    /// record was read.
    pub fn class(&self, several: bool, complete: bool) -> Option<SessionClass> {
        if !self.commands {
            return None;
        }
        Some(if several {
            SEVERAL
        } else if self.more {
            // One command that does more is enough, whatever was not read.
            MORE
        } else if !complete {
            INCOMPLETE
        } else if !self.ended {
            OPEN
        } else {
            READING_ONLY
        })
    }
}

/// Every part of the command line only reads.
pub fn only_reads(line: &str) -> bool {
    // A substitution runs a command wherever it stands, inside quotes too.
    if line.contains('`') || line.contains("$(") || line.contains("<(") {
        return false;
    }
    match split(line) {
        Some(parts) => parts.iter().all(|part| part_reads(&part.words, part.piped_in)),
        None => false,
    }
}

struct Part {
    words: Vec<String>,
    /// Its input is the output of the part before it.
    piped_in: bool,
}

/// The command line as the shell would cut it, quotes respected. `None` for
/// anything that redirects to or from a file, or an unclosed quote.
fn split(line: &str) -> Option<Vec<Part>> {
    let mut parts = Vec::new();
    let mut words: Vec<String> = Vec::new();
    let mut word = String::new();
    let mut quoted = false;
    let mut quote: Option<char> = None;
    let mut piped_in = false;
    let mut chars = line.chars().peekable();

    fn end_word(words: &mut Vec<String>, word: &mut String, quoted: &mut bool) {
        if !word.is_empty() || *quoted {
            words.push(std::mem::take(word));
        }
        *quoted = false;
    }

    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            match c {
                _ if c == q => quote = None,
                '\\' if q == '"' => word.extend(chars.next()),
                _ => word.push(c),
            }
            continue;
        }
        match c {
            '\'' | '"' => {
                quote = Some(c);
                quoted = true;
            }
            '\\' => word.extend(chars.next()),
            ' ' | '\t' | '\r' => end_word(&mut words, &mut word, &mut quoted),
            ';' | '\n' | '|' | '&' => {
                end_word(&mut words, &mut word, &mut quoted);
                let doubled = (c == '|' || c == '&') && chars.peek() == Some(&c);
                if doubled {
                    chars.next();
                }
                if !words.is_empty() {
                    parts.push(Part { words: std::mem::take(&mut words), piped_in });
                }
                piped_in = c == '|' && !doubled;
            }
            '<' => return None,
            '>' => {
                // Only throwing output away is allowed: >/dev/null, 2>&1.
                if matches!(word.as_str(), "1" | "2") && !quoted {
                    word.clear();
                }
                end_word(&mut words, &mut word, &mut quoted);
                if chars.peek() == Some(&'>') {
                    chars.next();
                }
                if chars.peek() == Some(&'&') {
                    chars.next();
                    if !matches!(chars.next(), Some('1' | '2')) {
                        return None;
                    }
                    continue;
                }
                while chars.peek() == Some(&' ') {
                    chars.next();
                }
                let mut target = String::new();
                while let Some(next) = chars.peek().copied().filter(|n| !" \t\r\n;|&<>".contains(*n)) {
                    target.push(next);
                    chars.next();
                }
                if target != "/dev/null" {
                    return None;
                }
            }
            _ => word.push(c),
        }
    }
    if quote.is_some() {
        return None;
    }
    end_word(&mut words, &mut word, &mut quoted);
    if !words.is_empty() {
        parts.push(Part { words, piped_in });
    }
    Some(parts)
}

/// Programs that only read, whatever they are given.
const ALWAYS_READS: &[&str] = &[
    "arch", "cat", "cd", "cut", "df", "du", "echo", "egrep", "exit", "false", "fgrep", "free", "getconf",
    "grep", "groups", "head", "help", "id", "last", "logout", "ls", "lsblk", "lscpu", "lsmod", "lspci",
    "lsusb", "netstat", "nproc", "printenv", "ps", "pwd", "stat", "tail", "test", "tty", "type",
    "uname", "uptime", "w", "wc", "which", "who", "whoami", "[",
];

/// Words that only ask for another shell or leave a device's menu, when they
/// stand alone and nothing is fed to them.
const SHELL_WORDS: &[&str] =
    &["ash", "bash", "enable", "linuxshell", "sh", "shell", "start", "system", "config", "configure"];

fn part_reads(words: &[String], piped_in: bool) -> bool {
    let Some((first, args)) = words.split_first() else {
        return true;
    };
    // Only the system's own directories: ./x and /tmp/x are somebody's file.
    let program = ["/usr/local/bin/", "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/"]
        .iter()
        .find_map(|dir| first.strip_prefix(dir))
        .unwrap_or(first);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if ALWAYS_READS.contains(&program) {
        return true;
    }
    if SHELL_WORDS.contains(&program) {
        return !piped_in && matches!(args.as_slice(), [] | ["terminal"] | ["-i"]);
    }
    match program {
        "busybox" => match args.split_first() {
            None => true,
            // An applet that does not exist, asked for to see the answer.
            Some((applet, [])) if applet.len() >= 3 && applet.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_') => true,
            Some(_) => part_reads(&words[1..], piped_in),
        },
        "command" => args.first() == Some(&"-v"),
        // Printing the clock or the name reads; giving one a value sets it.
        "date" => args.iter().all(|a| a.starts_with('+') || matches!(*a, "-u" | "-R" | "-I")),
        "hostname" => args.iter().all(|a| matches!(*a, "-a" | "-f" | "-i" | "-I" | "-s" | "-d")),
        "env" | "history" | "mount" | "dmesg" => args.is_empty(),
        "top" => args.iter().all(|a| a.starts_with('-') || a.chars().all(|c| c.is_ascii_digit())),
        "ifconfig" => args.len() <= 1,
        "ip" => {
            let rest: Vec<&str> = args.iter().copied().skip_while(|a| a.starts_with('-')).collect();
            matches!(rest.as_slice(), [object] | [object, "show" | "list"]
                if matches!(*object, "a" | "addr" | "address" | "r" | "route" | "l" | "link" | "n" | "neigh"))
        }
        "crontab" => args.as_slice() == ["-l"],
        // awk can write and run; printing fields cannot.
        "awk" => awk_reads(&args),
        _ => false,
    }
}

/// The field separator and variables are the only options that keep an `awk` call
/// reading: the others load a program or a library, or rewrite the input file.
fn awk_reads<S: AsRef<str>>(args: &[S]) -> bool {
    let mut args = args.iter().map(AsRef::as_ref);
    while let Some(arg) = args.next() {
        if arg.contains("system") || arg.contains('>') || arg.contains('|') || arg.contains("getline") {
            return false;
        }
        if arg == "-F" || arg == "-v" {
            args.next();
        } else if arg.len() > 1 && arg.starts_with('-') && !arg.starts_with("-F") && !arg.starts_with("-v") {
            return false;
        }
    }
    true
}

#[cfg(test)]
#[path = "session_class_tests.rs"]
mod tests;
