//! The members of an ordinary ZIP file, as its central directory names them
//! (APIARY#4675).
//!
//! Read here rather than through the `zip` crate, which keeps entries in a map
//! by name: two members with one name would become one, and the analyst has
//! to be able to pick either. The file is hostile input. Every offset is
//! checked against the bytes that are there, only stored and deflated members
//! are unpacked, never past the size the directory declares, and nothing is
//! written to disk.

use std::io::Read;

const END: &[u8] = b"PK\x05\x06";
const ENTRY: &[u8] = b"PK\x01\x02";
const LOCAL: &[u8] = b"PK\x03\x04";
const ZIP64_LOCATOR: &[u8] = b"PK\x06\x07";

#[derive(Debug, Clone)]
pub struct Entry {
    /// Its place in the central directory, from 0.
    pub ordinal: usize,
    /// The name's bytes as stored.
    pub name: Vec<u8>,
    pub method: u16,
    pub flags: u16,
    pub crc: u32,
    pub compressed: u64,
    pub size: u64,
    /// Where the member's local header starts in the file.
    pub header: u64,
}

#[derive(Debug)]
pub struct Directory {
    /// The first `keep` entries.
    pub entries: Vec<Entry>,
    /// Every entry the directory holds, counted and not taken from its end record.
    pub total: usize,
    /// Where the central directory starts; no member's data reaches into it.
    start: usize,
}

fn u16_at(data: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([data[at], data[at + 1]])
}

fn u32_at(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]])
}

pub fn read(data: &[u8], keep: usize) -> Result<Directory, &'static str> {
    const NOT_ZIP: &str = "not an ordinary ZIP file: it has no central directory at its end";
    let last = data.len().checked_sub(22).ok_or(NOT_ZIP)?;
    let end = (last.saturating_sub(u16::MAX as usize)..=last)
        .rev()
        .find(|&at| data[at..].starts_with(END) && at + 22 + u16_at(data, at + 20) as usize <= data.len())
        .ok_or(NOT_ZIP)?;
    let (size, offset) = (u32_at(data, end + 12), u32_at(data, end + 16));
    let zip64 = size == u32::MAX || offset == u32::MAX || u16_at(data, end + 10) == u16::MAX;
    if zip64 || end.checked_sub(20).is_some_and(|at| data[at..].starts_with(ZIP64_LOCATOR)) {
        return Err("ZIP64 archives are not listed");
    }
    if u16_at(data, end + 4) != 0 || u16_at(data, end + 6) != 0 {
        return Err("archives in several parts are not listed");
    }
    // Bytes in front of the archive (a self-extracting file) move every offset.
    let before = end.checked_sub(size as usize).and_then(|at| at.checked_sub(offset as usize)).ok_or(NOT_ZIP)?;
    let start = before + offset as usize;

    let (mut entries, mut total, mut at) = (Vec::new(), 0, start);
    while at + 46 <= end && data[at..].starts_with(ENTRY) {
        let name_len = u16_at(data, at + 28) as usize;
        let next = at + 46 + name_len + u16_at(data, at + 30) as usize + u16_at(data, at + 32) as usize;
        if next > end {
            return Err("the central directory is cut short");
        }
        if entries.len() < keep {
            entries.push(Entry {
                ordinal: total,
                name: data[at + 46..at + 46 + name_len].to_vec(),
                method: u16_at(data, at + 10),
                flags: u16_at(data, at + 8),
                crc: u32_at(data, at + 16),
                compressed: u64::from(u32_at(data, at + 20)),
                size: u64::from(u32_at(data, at + 24)),
                header: before as u64 + u64::from(u32_at(data, at + 42)),
            });
        }
        total += 1;
        at = next;
    }
    if at != end {
        return Err("the central directory is damaged");
    }
    Ok(Directory { entries, total, start })
}

/// Why an entry cannot be unpacked, as far as the directory alone tells.
pub fn refusal(entry: &Entry, max: u64) -> Option<&'static str> {
    if entry.name.ends_with(b"/") && entry.size == 0 {
        Some("a directory")
    } else if entry.flags & 1 != 0 || entry.method == 99 {
        Some("encrypted; archive passwords are not taken")
    } else if !matches!(entry.method, 0 | 8) {
        Some("compressed with a method that is not supported")
    } else if entry.size == 0 {
        Some("empty")
    } else if entry.size > max {
        Some("larger than the limit for one sample")
    } else {
        None
    }
}

/// The bytes of one entry, only when they are exactly what the directory declares.
pub fn unpack(data: &[u8], directory: &Directory, entry: &Entry, max: u64) -> Result<Vec<u8>, &'static str> {
    const MISSING: &str = "its data is not in the archive";
    const DIFFERS: &str = "its data does not match the archive's directory";
    if let Some(why) = refusal(entry, max) {
        return Err(why);
    }
    let header = usize::try_from(entry.header).map_err(|_| MISSING)?;
    if header.checked_add(30).is_none_or(|to| to > directory.start) || !data[header..].starts_with(LOCAL) {
        return Err(MISSING);
    }
    let from = header + 30 + u16_at(data, header + 26) as usize + u16_at(data, header + 28) as usize;
    let packed = usize::try_from(entry.compressed)
        .ok()
        .and_then(|n| from.checked_add(n))
        .filter(|&to| to <= directory.start)
        .and_then(|to| data.get(from..to))
        .ok_or(MISSING)?;
    let bytes = if entry.method == 0 {
        if entry.compressed != entry.size {
            return Err(DIFFERS);
        }
        packed.to_vec()
    } else {
        let mut bytes = Vec::new();
        flate2::read::DeflateDecoder::new(packed)
            .take(entry.size + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| DIFFERS)?;
        bytes
    };
    let mut crc = flate2::Crc::new();
    crc.update(&bytes);
    if bytes.len() as u64 != entry.size || crc.sum() != entry.crc {
        return Err(DIFFERS);
    }
    Ok(bytes)
}

/// A ZIP put together byte by byte, so a test can say what a writer library
/// would refuse to: two entries with one name, or a directory that lies.
#[cfg(test)]
pub(crate) mod build {
    use std::io::Write;

    pub struct Member<'a> {
        pub name: &'a str,
        pub data: &'a [u8],
        pub deflate: bool,
        pub flags: u16,
        /// The method written, when it is not the one used.
        pub method: Option<u16>,
        /// The size written, when it is not the data's.
        pub size: Option<u32>,
    }

    pub fn member<'a>(name: &'a str, data: &'a [u8]) -> Member<'a> {
        Member { name, data, deflate: false, flags: 0, method: None, size: None }
    }

    pub fn zip(members: &[Member]) -> Vec<u8> {
        let (mut out, mut directory) = (Vec::new(), Vec::new());
        for m in members {
            let packed = if m.deflate {
                let mut encoder = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
                encoder.write_all(m.data).unwrap();
                encoder.finish().unwrap()
            } else {
                m.data.to_vec()
            };
            let mut crc = flate2::Crc::new();
            crc.update(m.data);
            let method = m.method.unwrap_or(if m.deflate { 8 } else { 0 });
            let size = m.size.unwrap_or(m.data.len() as u32);
            let fixed: Vec<u8> = [
                &20u16.to_le_bytes()[..],
                &m.flags.to_le_bytes(),
                &method.to_le_bytes(),
                &[0; 4],
                &crc.sum().to_le_bytes(),
                &(packed.len() as u32).to_le_bytes(),
                &size.to_le_bytes(),
                &(m.name.len() as u16).to_le_bytes(),
                &0u16.to_le_bytes(),
            ]
            .concat();
            let header = out.len() as u32;
            out.extend_from_slice(super::LOCAL);
            out.extend_from_slice(&fixed);
            out.extend_from_slice(m.name.as_bytes());
            out.extend_from_slice(&packed);
            directory.extend_from_slice(super::ENTRY);
            directory.extend_from_slice(&20u16.to_le_bytes());
            directory.extend_from_slice(&fixed);
            directory.extend_from_slice(&[0; 10]);
            directory.extend_from_slice(&header.to_le_bytes());
            directory.extend_from_slice(m.name.as_bytes());
        }
        let offset = out.len() as u32;
        out.extend_from_slice(&directory);
        out.extend_from_slice(super::END);
        out.extend_from_slice(&[0; 4]);
        for _ in 0..2 {
            out.extend_from_slice(&(members.len() as u16).to_le_bytes());
        }
        out.extend_from_slice(&(directory.len() as u32).to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::build::{member, zip, Member};
    use super::*;

    const MAX: u64 = 1 << 20;

    fn all(data: &[u8]) -> Vec<Result<Vec<u8>, &'static str>> {
        let directory = read(data, 100).expect("a directory");
        directory.entries.iter().map(|e| unpack(data, &directory, e, MAX)).collect()
    }

    #[test]
    fn two_members_with_one_name_are_both_there() {
        let data = zip(&[member("a.exe", b"first"), Member { deflate: true, ..member("a.exe", b"second") }]);
        assert_eq!(all(&data), vec![Ok(b"first".to_vec()), Ok(b"second".to_vec())]);
    }

    #[test]
    fn an_archive_from_a_writer_library_reads_the_same() {
        let mut out = std::io::Cursor::new(Vec::new());
        let mut writer = zip::ZipWriter::new(&mut out);
        let options = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        writer.add_directory("d/", options).unwrap();
        writer.start_file("d/x", options).unwrap();
        std::io::Write::write_all(&mut writer, &[7; 5000]).unwrap();
        writer.finish().unwrap();
        assert_eq!(all(&out.into_inner()), vec![Err("a directory"), Ok(vec![7; 5000])]);
    }

    #[test]
    fn bytes_in_front_of_the_archive_move_the_offsets() {
        let data = [b"MZ stub".to_vec(), zip(&[member("x", b"body")])].concat();
        assert_eq!(all(&data), vec![Ok(b"body".to_vec())]);
    }

    #[test]
    fn what_cannot_be_unpacked_says_why() {
        let bomb = vec![0u8; 100_000];
        let data = zip(&[
            Member { flags: 1, ..member("locked", b"x") },
            Member { method: Some(14), ..member("lzma", b"x") },
            member("empty", b""),
            Member { size: Some(10), deflate: true, ..member("bomb", &bomb) },
            Member { size: Some(u32::try_from(MAX).unwrap() + 1), ..member("huge", b"x") },
            Member { size: Some(9), ..member("short", b"x") },
        ]);
        let why: Vec<_> = all(&data).into_iter().map(Result::unwrap_err).collect();
        assert_eq!(
            why,
            [
                "encrypted; archive passwords are not taken",
                "compressed with a method that is not supported",
                "empty",
                "its data does not match the archive's directory",
                "larger than the limit for one sample",
                "its data does not match the archive's directory",
            ]
        );
    }

    #[test]
    fn the_entries_are_counted_past_the_ones_kept() {
        let names: Vec<String> = (0..201).map(|i| format!("{i}")).collect();
        let members: Vec<Member> = names.iter().map(|n| member(n, b"x")).collect();
        let directory = read(&zip(&members), 200).unwrap();
        assert_eq!((directory.entries.len(), directory.total), (200, 201));
    }

    #[test]
    fn a_file_without_a_whole_directory_is_refused() {
        let data = zip(&[member("x", b"body")]);
        assert!(read(&data[..data.len() - 1], 10).is_err(), "no end record");
        assert!(read(b"PK\x03\x04 only a local header, no directory", 10).is_err());
        assert!(read(b"", 10).is_err());
        let mut zip64 = data.clone();
        let end = zip64.len() - 22;
        zip64[end + 16..end + 20].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(read(&zip64, 10).unwrap_err(), "ZIP64 archives are not listed");
        // Any cut or overwritten byte is an answer, never a panic.
        for at in 0..data.len() {
            let mut broken = data.clone();
            broken[at] ^= 0xff;
            for bytes in [&broken[..], &data[at..], &data[..at]] {
                if let Ok(directory) = read(bytes, 10) {
                    for entry in &directory.entries {
                        let _ = unpack(bytes, &directory, entry, MAX);
                    }
                }
            }
        }
    }
}
