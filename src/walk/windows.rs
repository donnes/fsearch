//! Listing a folder on Windows: FindFirstFileExW hands over each entry's
//! name, attributes, size and date in one call, so nothing is opened per
//! entry.
//!
//! The index's root holds the drives (`/C:`). The crawl crosses into the
//! fixed ones and no others: removable, optical and network drives are
//! flagged FLAG_MOUNT, as macOS flags its mount points. Symbolic links and
//! junctions (which also mount volumes in folders) are links, never
//! descended into.

use super::{FLAG_HIDDEN, FLAG_MOUNT, KIND_DIR, KIND_FILE, KIND_LINK, Listing, NONE, RawEnt};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, FILETIME, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_REPARSE_POINT, FIND_FIRST_EX_LARGE_FETCH, FindClose, FindExInfoBasic,
    FindExSearchNameMatch, FindFirstFileExW, FindNextFileW, GetDriveTypeW, GetLogicalDrives, WIN32_FIND_DATAW,
};

// (winnt.h; windows-sys keeps them behind features this crate has no other use for.)
const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
const DRIVE_FIXED: u32 = 3;
const DRIVE_RAMDISK: u32 = 6;

/// A folder being listed: its search handle holds the first entry already,
/// so a folder we may not read fails to open, as on Unix. The index's root
/// (the drives) has no handle.
pub(super) struct Dir {
    /// The folder's verbatim path (`\\?\C:\Users`), no terminator; empty
    /// for the root.
    path: Vec<u16>,
    find: Option<(HANDLE, Box<WIN32_FIND_DATAW>)>,
}

// The handle is used by one thread at a time: listing takes `&mut`.
unsafe impl Send for Dir {}
unsafe impl Sync for Dir {}

impl Dir {
    pub(super) fn open(path: &[u8]) -> std::io::Result<Dir> {
        if path == b"/" {
            return Ok(Dir { path: Vec::new(), find: None });
        }
        let os = crate::sys::os_path(path);
        let mut wide: Vec<u16> = r"\\?\".encode_utf16().collect();
        wide.extend(os.as_os_str().encode_wide());
        if wide.last() == Some(&u16::from(b'\\')) {
            wide.pop();
        }
        Dir::find(wide)
    }

    pub(super) fn child(&self, name: &[u8]) -> std::io::Result<Dir> {
        if self.path.is_empty() {
            return Dir::open(&crate::live::join(b"/", name));
        }
        let mut wide = self.path.clone();
        wide.push(u16::from(b'\\'));
        wide.extend(crate::sys::os_path(name).as_os_str().encode_wide());
        Dir::find(wide)
    }

    fn find(path: Vec<u16>) -> std::io::Result<Dir> {
        let mut pattern = path.clone();
        pattern.extend([u16::from(b'\\'), u16::from(b'*'), 0]);
        let mut data: Box<WIN32_FIND_DATAW> = Box::default();
        let h = unsafe {
            FindFirstFileExW(
                pattern.as_ptr(),
                FindExInfoBasic,
                (&raw mut *data).cast(),
                FindExSearchNameMatch,
                std::ptr::null(),
                FIND_FIRST_EX_LARGE_FETCH,
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Dir { path, find: Some((h, data)) })
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        if let Some((h, _)) = self.find.take() {
            unsafe { FindClose(h) };
        }
    }
}

pub(super) fn list(d: &mut Dir, l: &mut Listing) {
    let Some((h, mut data)) = d.find.take() else { return list_drives(l) };
    loop {
        add(&data, l);
        if unsafe { FindNextFileW(h, &mut *data) } == 0 {
            break;
        }
    }
    unsafe { FindClose(h) };
}

fn add(f: &WIN32_FIND_DATAW, l: &mut Listing) {
    let len = f.cFileName.iter().position(|&c| c == 0).unwrap_or(f.cFileName.len());
    let wide = &f.cFileName[..len];
    if wide == [u16::from(b'.')] || wide == [u16::from(b'.'); 2] {
        return;
    }
    let name = std::ffi::OsString::from_wide(wide).into_encoded_bytes();
    let a = f.dwFileAttributes;
    // A reparse point's tag is in dwReserved0. Only links and junctions lead
    // elsewhere; other tags (cloud files, deduplicated files) are the entry.
    let link = a & FILE_ATTRIBUTE_REPARSE_POINT != 0 && matches!(f.dwReserved0, IO_REPARSE_TAG_SYMLINK | IO_REPARSE_TAG_MOUNT_POINT);
    let mut kind = if link {
        KIND_LINK
    } else if a & FILE_ATTRIBUTE_DIRECTORY != 0 {
        KIND_DIR
    } else {
        KIND_FILE
    };
    if a & FILE_ATTRIBUTE_HIDDEN != 0 {
        kind |= FLAG_HIDDEN;
    }
    let size = if kind & 3 == KIND_DIR { 0 } else { (u64::from(f.nFileSizeHigh) << 32) | u64::from(f.nFileSizeLow) };
    l.ents.push(RawEnt {
        name_off: l.names.len() as u32,
        name_len: name.len() as u16,
        kind,
        size,
        mtime: unix_secs(&f.ftLastWriteTime),
        child: NONE,
    });
    l.names.extend_from_slice(&name);
}

/// A FILETIME (100 ns ticks since 1601) in seconds since 1970.
fn unix_secs(t: &FILETIME) -> u32 {
    let ticks = (u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime);
    (ticks / 10_000_000).saturating_sub(11_644_473_600).min(u64::from(u32::MAX)) as u32
}

/// The root: one folder per drive letter.
fn list_drives(l: &mut Listing) {
    let mask = unsafe { GetLogicalDrives() };
    for i in 0..26u8 {
        if mask & (1 << i) == 0 {
            continue;
        }
        let name = [b'A' + i, b':'];
        let kind = if crosses(name[0]) { KIND_DIR } else { KIND_DIR | FLAG_MOUNT };
        l.ents.push(RawEnt { name_off: l.names.len() as u32, name_len: 2, kind, size: 0, mtime: 0, child: NONE });
        l.names.extend_from_slice(&name);
    }
}

/// Is drive `letter` part of the local disk, which the crawl crosses into?
fn crosses(letter: u8) -> bool {
    let root = [u16::from(letter), u16::from(b':'), u16::from(b'\\'), 0];
    matches!(unsafe { GetDriveTypeW(root.as_ptr()) }, DRIVE_FIXED | DRIVE_RAMDISK)
}

/// The drives the crawl crosses into, as the index spells them (`/C:`).
pub(crate) fn local_drives() -> Vec<Vec<u8>> {
    let mut l = Listing::default();
    list_drives(&mut l);
    l.ents
        .iter()
        .filter(|e| e.kind & FLAG_MOUNT == 0)
        .map(|e| crate::live::join(b"/", &l.names[e.name_off as usize..][..e.name_len as usize]))
        .collect()
}

/// Windows lists every entry with its attributes, so a folder is never
/// known to be empty before it is opened.
pub(super) fn entry_count(_dir: &Dir, _name: &[u8]) -> Option<u32> {
    None
}

/// A refusal the walk records: a folder the user may not read.
pub(crate) fn denied(e: &std::io::Error) -> bool {
    e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32)
}

/// Is the folder at `path` a mount point, as a listing of its parent flags
/// one (FLAG_MOUNT)? Only drives the crawl doesn't cross into are.
pub fn is_mount(path: &[u8]) -> bool {
    matches!(path, [b'/', d, b':'] if d.is_ascii_uppercase() && unsafe { GetLogicalDrives() } & (1 << (d - b'A')) != 0 && !crosses(*d))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A listing's kinds, sizes and dates come from the folder's search,
    /// and the root holds the system drive.
    #[test]
    fn lists_with_find() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join(format!("fsearch-find-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("f.txt"), b"hello").unwrap();
        let l = crate::walk::list_one(&crate::sys::index_path(&root)).unwrap();
        let _ = std::fs::remove_dir_all(&root);
        let mut got: Vec<(&[u8], u8, u64)> =
            l.ents.iter().map(|e| (&l.names[e.name_off as usize..][..e.name_len as usize], e.kind, e.size)).collect();
        got.sort();
        assert_eq!(got, [(&b"f.txt"[..], KIND_FILE, 5), (b"sub", KIND_DIR, 0)]);
        assert!(l.ents.iter().all(|e| e.mtime > 0));
        let drives = crate::walk::list_one(b"/").unwrap();
        assert!(drives.names.windows(2).any(|n| n == b"C:"));
        assert!(!is_mount(b"/C:"));
    }
}
