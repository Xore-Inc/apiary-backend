//! Whether a packed file can go to a view-only account.
//!
//! Plain bytes lose what is withheld on the way out, a packed file cannot. So
//! it is unpacked and read, and not sent when something in it would be taken
//! out, or when it cannot be read at all.

use std::io::Read;

use crate::archive_zip;

/// Of all that is unpacked from one file.
const MAX_UNPACKED: u64 = 64 << 20;
const MAX_ENTRIES: usize = 2_000;
/// An archive in an archive in an archive.
const MAX_DEPTH: usize = 3;

const GZIP: &[u8] = &[0x1f, 0x8b];
const ZIP: &[&[u8]] = &[b"PK\x03\x04", b"PK\x05\x06"];
/// 7-Zip, RAR, xz, bzip2, zstd, cabinet, LZ4.
const OTHERS: &[&[u8]] = &[b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07", b"\xfd7zXZ\0", b"BZh", b"\x28\xb5\x2f\xfd", b"MSCF\0\0\0\0", b"\x04\x22\x4d\x18"];

fn is_zip(bytes: &[u8]) -> bool {
    ZIP.iter().any(|start| bytes.starts_with(start))
}

pub(crate) fn is_packed(bytes: &[u8]) -> bool {
    bytes.starts_with(GZIP) || is_zip(bytes) || OTHERS.iter().any(|start| bytes.starts_with(start))
}

/// Whether the file was read whole and `holds` nothing in any part of it.
pub(crate) fn can_be_shown(bytes: &[u8], holds: &dyn Fn(&[u8]) -> bool) -> bool {
    shown(bytes, holds, &mut MAX_UNPACKED.clone(), MAX_DEPTH)
}

fn shown(bytes: &[u8], holds: &dyn Fn(&[u8]) -> bool, left: &mut u64, depth: usize) -> bool {
    if holds(bytes) {
        return false;
    }
    if !is_packed(bytes) {
        return true;
    }
    if depth == 0 {
        return false;
    }
    let inner = |unpacked: Vec<u8>, left: &mut u64| {
        *left -= unpacked.len() as u64;
        shown(&unpacked, holds, left, depth - 1)
    };
    if bytes.starts_with(GZIP) {
        let mut unpacked = Vec::new();
        let read = flate2::read::MultiGzDecoder::new(bytes).take(*left + 1).read_to_end(&mut unpacked);
        return read.is_ok() && unpacked.len() as u64 <= *left && inner(unpacked, left);
    }
    if !is_zip(bytes) {
        return false;
    }
    let Ok(directory) = archive_zip::read(bytes, MAX_ENTRIES) else { return false };
    directory.total <= MAX_ENTRIES
        && directory.entries.iter().all(|entry| {
            // An empty one: nothing stored, or the two bytes that deflate makes of it.
            if entry.size == 0 {
                return entry.compressed <= 2;
            }
            archive_zip::unpack(bytes, &directory, entry, *left).is_ok_and(|unpacked| inner(unpacked, left))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive_zip::build::{member, zip, Member};
    use std::io::Write;

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn a_packed_file_goes_out_only_when_it_was_read_and_holds_nothing() {
        let holds = |bytes: &[u8]| bytes.windows(4).any(|four| four == b"hush");
        let can = |bytes: &[u8]| can_be_shown(bytes, &holds);
        let plain = zip(&[Member { deflate: true, ..member("a.txt", b"marigold") }, member("dir/", b"")]);
        assert!(can(&plain) && can(&gzip(b"marigold")) && can(&gzip(&plain)) && can(b"marigold"));
        let told = zip(&[member("a.txt", b"marigold"), Member { deflate: true, ..member("b.txt", b"hush, hush, hush") }]);
        assert!(!can(&told) && !can(&gzip(&told)) && !can(&gzip(b"hush hush hush")));
        assert!(!can(&zip(&[member("hush.txt", b"a")])), "a name in the directory");
        let mut claims_to_be_empty = zip(&[member("a.txt", b"marigold")]);
        let directory = claims_to_be_empty.windows(4).position(|four| four == b"PK\x01\x02").unwrap();
        claims_to_be_empty[directory + 24..directory + 28].fill(0);
        assert!(!can(&claims_to_be_empty));
        // What cannot be read: locked, cut, a form that is not unpacked here, too deep.
        let locked = zip(&[Member { flags: 1, ..member("a.txt", b"marigold") }]);
        let deep = (0..4).fold(b"marigold".to_vec(), |inner, _| gzip(&inner));
        assert!(!can(&locked) && !can(&gzip(b"marigold")[..12]) && !can(b"7z\xbc\xaf\x27\x1cmarigold") && !can(&deep));
    }
}
