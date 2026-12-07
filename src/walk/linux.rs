//! Listing a folder on Linux: getdents64(2) for the names, then one
//! statx(2) per entry, relative to the folder, for its type, size and mtime.
//!
//! The crawl crosses into the mounts that make up the local disk, as read
//! from /proc/self/mountinfo, and no others: not virtual filesystems (/proc,
//! /sys, /dev, /run), network shares, other volumes (under /mnt and /media),
//! or btrfs subvolumes nobody mounted, which are mostly snapshots. Those are
//! flagged FLAG_MOUNT, as macOS flags its mount points.

use super::{CACHE_TAG, FLAG_MOUNT, KIND_DIR, KIND_FILE, KIND_LINK, KIND_OTHER, Listing, NONE, RawEnt};
use std::cell::RefCell;
use std::collections::HashSet;
use std::ffi::{CStr, CString};

thread_local! {
    static BUF: RefCell<Vec<u8>> = RefCell::new(vec![0u8; 64 * 1024]);
    static ENTS: RefCell<Vec<(usize, usize, u8)>> = const { RefCell::new(Vec::new()) };
}

const MASK: u32 = libc::STATX_TYPE | libc::STATX_SIZE | libc::STATX_MTIME | libc::STATX_MNT_ID;

/// Filesystems that store files on a local disk (tmpfs: /tmp's).
#[rustfmt::skip]
const LOCAL: &[&str] = &[
    "ext2", "ext3", "ext4", "btrfs", "xfs", "f2fs", "bcachefs", "zfs", "jfs", "nilfs2", "reiserfs",
    "vfat", "exfat", "ntfs", "ntfs3", "fuseblk", "hfsplus", "tmpfs",
];

/// Where other volumes are mounted, and the virtual filesystems' homes.
const ELSEWHERE: &[&[u8]] = &[b"/mnt", b"/media", b"/run", b"/proc", b"/sys", b"/dev"];

#[inline]
fn stat_at(dir: i32, name: &CStr, flags: i32) -> Option<libc::statx> {
    let mut s = std::mem::MaybeUninit::<libc::statx>::uninit();
    let flags = flags | libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT | libc::AT_STATX_DONT_SYNC;
    // Safety: Linux statx(2) zero-initializes and writes the entire struct on success.
    (unsafe { libc::statx(dir, name.as_ptr(), flags, MASK, s.as_mut_ptr()) } == 0).then(|| unsafe { s.assume_init() })
}

/// The mount ids of the local disk's own mounts.
fn local_mounts() -> &'static HashSet<u64> {
    static M: std::sync::OnceLock<HashSet<u64>> = std::sync::OnceLock::new();
    M.get_or_init(|| std::fs::read("/proc/self/mountinfo").map(|b| parse_mounts(&b)).unwrap_or_default())
}

/// The ids of the mounts in `info` (mountinfo's format) the crawl crosses into.
fn parse_mounts(info: &[u8]) -> HashSet<u64> {
    info.split(|&b| b == b'\n')
        .filter_map(|line| {
            let f: Vec<&[u8]> = line.split(|&b| b == b' ').collect();
            let id = std::str::from_utf8(f.first()?).ok()?.parse().ok()?;
            let at = unescape(f.get(4)?);
            let fs = std::str::from_utf8(f.get(f.iter().position(|x| *x == b"-")? + 1)?).ok()?;
            let elsewhere = ELSEWHERE.iter().any(|e| crate::engine::under(&at, e)) || at.ends_with(b"/.snapshots");
            (LOCAL.contains(&fs) && !elsewhere).then_some(id)
        })
        .collect()
}

/// A mountinfo path, whose spaces, tabs, newlines and backslashes are octal
/// escapes (`\040`).
fn unescape(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        let octal = s.get(i + 1..i + 4).filter(|d| s[i] == b'\\' && d.iter().all(|c| (b'0'..=b'7').contains(c)));
        match octal {
            Some(d) => {
                out.push(d.iter().fold(0u8, |v, c| v.wrapping_mul(8) + (c - b'0')));
                i += 4;
            }
            None => {
                out.push(s[i]);
                i += 1;
            }
        }
    }
    out
}

/// Does the crawl go from a folder (`here`) into its subfolder `child`?
fn crosses(here: &libc::statx, child: &libc::statx) -> bool {
    if here.stx_mask & child.stx_mask & libc::STATX_MNT_ID != 0 && child.stx_mnt_id != here.stx_mnt_id {
        return local_mounts().contains(&child.stx_mnt_id);
    }
    (child.stx_dev_major, child.stx_dev_minor) == (here.stx_dev_major, here.stx_dev_minor)
}

fn is_dir(s: &libc::statx) -> bool {
    s.stx_mode as u32 & libc::S_IFMT == libc::S_IFDIR
}

/// Each batch getdents64 returns for the folder `fd`.
fn batches(fd: i32, mut f: impl FnMut(&[u8])) {
    BUF.with_borrow_mut(|buf| {
        loop {
            let n = unsafe { libc::syscall(libc::SYS_getdents64, fd, buf.as_mut_ptr(), buf.len()) };
            if n <= 0 {
                break;
            }
            f(&buf[..n as usize]);
        }
    });
}

/// A batch's entries (but "." and ".."), with their d_type.
fn entries(batch: &[u8]) -> impl Iterator<Item = (&CStr, u8)> {
    let mut p = 0;
    std::iter::from_fn(move || {
        // struct linux_dirent64: ino u64, off i64, reclen u16, type u8, name.
        let rec = batch.get(p..).filter(|r| r.len() >= 19)?;
        let len = u16::from_ne_bytes([rec[16], rec[17]]) as usize;
        p += len;
        Some((CStr::from_bytes_until_nul(&rec[19..len]).unwrap_or_default(), rec[18]))
    })
    .filter(|(name, _)| *name != c"." && *name != c"..")
}

pub(super) fn list_fd(fd: i32, l: &mut Listing) {
    let mut here: Option<Option<libc::statx>> = None;
    batches(fd, |batch| {
        ENTS.with_borrow_mut(|ents| {
            ents.clear();
            let mut p = 0;
            let mut bytes = 0usize;
            while p + 19 <= batch.len() {
                let len = u16::from_ne_bytes([batch[p + 16], batch[p + 17]]) as usize;
                let d_type = batch[p + 18];
                let name_start = p + 19;
                let rec_end = p + len;
                p = rec_end;
                let nlen = memchr::memchr(0, &batch[name_start..rec_end]).unwrap_or(0);
                let nb = &batch[name_start..name_start + nlen];
                if nb == b"." || nb == b".." {
                    continue;
                }
                ents.push((name_start, nlen, d_type));
                bytes += nlen;
            }
            l.ents.reserve_exact(ents.len());
            l.names.reserve_exact(bytes);
            for &(name_start, nlen, d_type) in ents.iter() {
                // Safety: memchr(0) found the NUL terminator at name_start + nlen.
                let cname = unsafe { CStr::from_bytes_with_nul_unchecked(&batch[name_start..=name_start + nlen]) };
                let (kind, size, mtime) = match stat_at(fd, cname, 0) {
                    Some(s) => {
                        let kind = match s.stx_mode as u32 & libc::S_IFMT {
                            libc::S_IFREG => KIND_FILE,
                            libc::S_IFDIR => {
                                let h = *here.get_or_insert_with(|| stat_at(fd, c"", libc::AT_EMPTY_PATH));
                                if h.is_some_and(|h| crosses(&h, &s)) { KIND_DIR } else { KIND_DIR | FLAG_MOUNT }
                            }
                            libc::S_IFLNK => KIND_LINK,
                            _ => KIND_OTHER,
                        };
                        let size = if kind & 3 == KIND_DIR { 0 } else { s.stx_size };
                        (kind, size, s.stx_mtime.tv_sec.clamp(0, u32::MAX as i64) as u32)
                    }
                    None if std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) => continue,
                    None => (
                        match d_type {
                            libc::DT_REG => KIND_FILE,
                            libc::DT_DIR => {
                                let h = *here.get_or_insert_with(|| stat_at(fd, c"", libc::AT_EMPTY_PATH));
                                if h.is_some() { KIND_DIR } else { KIND_DIR | FLAG_MOUNT }
                            }
                            libc::DT_LNK => KIND_LINK,
                            _ => KIND_OTHER,
                        },
                        0,
                        0,
                    ),
                };
                let name = &batch[name_start..name_start + nlen];
                l.ents.push(RawEnt { name_off: l.names.len() as u32, name_len: nlen as u16, kind, size, mtime, child: NONE });
                l.names.extend_from_slice(name);
            }
        });
    });
}

/// Linux listings never mark a folder MAYBE_EMPTY, so this is never asked.
pub(super) fn entry_count(_dir: i32, _name: &CString) -> Option<u32> {
    None
}

/// Is the folder at `path` a mount point, as a listing of its parent flags
/// one (FLAG_MOUNT)?
pub fn is_mount(path: &[u8]) -> bool {
    let parent = &path[..path.iter().rposition(|&b| b == b'/').unwrap_or(0).max(1)];
    let (Ok(p), Ok(c)) = (CString::new(parent), CString::new(path)) else { return false };
    match (stat_at(libc::AT_FDCWD, &p, 0), stat_at(libc::AT_FDCWD, &c, 0)) {
        (Some(p), Some(c)) => is_dir(&c) && !crosses(&p, &c),
        _ => false,
    }
}

/// The folders in the folder `fd` that the crawl descends into, and
/// whether it holds a CACHEDIR.TAG file. Statting only the folders, this
/// is a fraction of `list_fd`'s cost.
pub(crate) fn subdirs(fd: i32) -> (Vec<CString>, bool) {
    let (mut dirs, mut tagged) = (Vec::new(), false);
    let mut here: Option<Option<libc::statx>> = None;
    batches(fd, |batch| {
        for (name, d_type) in entries(batch) {
            tagged |= d_type == libc::DT_REG && name.to_bytes() == CACHE_TAG;
            if (d_type == libc::DT_DIR || d_type == libc::DT_UNKNOWN)
                && stat_at(fd, name, 0).is_some_and(|s| {
                    is_dir(&s) && (*here.get_or_insert_with(|| stat_at(fd, c"", libc::AT_EMPTY_PATH))).is_some_and(|h| crosses(&h, &s))
                })
            {
                dirs.push(name.to_owned());
            }
        }
    });
    (dirs, tagged)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The local disk's mounts are crossed into; virtual filesystems, other
    /// volumes, network shares and snapshots are not.
    #[test]
    fn mounts_crossed() {
        let info = b"\
22 1 0:21 / /proc rw,nosuid - proc proc rw
24 1 0:5 / /dev rw - devtmpfs devtmpfs rw
29 1 0:27 /@ / rw,noatime - btrfs /dev/mapper/root rw
52 29 0:27 /@home /home rw,noatime - btrfs /dev/mapper/root rw
55 29 0:46 / /tmp rw - tmpfs tmpfs rw
56 29 259:1 / /boot rw - vfat /dev/nvme0n1p1 rw
61 29 0:52 / /mnt/secondary rw - ntfs3 /dev/mapper/secondary rw
62 26 0:53 / /run/media/u/USB rw - exfat /dev/sdb1 rw
63 29 0:54 / /home/u/nas rw - nfs4 nas:/share rw
64 29 0:27 /@snapshots /.snapshots rw - btrfs /dev/mapper/root rw
65 29 0:55 / /home/u/My\\040Disk rw - ext4 /dev/sdc1 rw
";
        let mut ids: Vec<u64> = parse_mounts(info).into_iter().collect();
        ids.sort();
        assert_eq!(ids, [29, 52, 55, 56, 65]);
        assert_eq!(unescape(b"/a\\040b\\134c"), b"/a b\\c");
    }

    /// A listing's kinds, sizes and mtimes come from statx, and a link is
    /// listed as itself, not what it points to.
    #[test]
    fn lists_with_statx() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join(format!("fsearch-statx-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("f.txt"), b"hello").unwrap();
        std::os::unix::fs::symlink("sub", root.join("link")).unwrap();
        let l = crate::walk::list_one(root.as_os_str().as_encoded_bytes()).unwrap();
        let _ = std::fs::remove_dir_all(&root);
        let mut got: Vec<(&[u8], u8, u64)> = l
            .ents
            .iter()
            .map(|e| (&l.names[e.name_off as usize..][..e.name_len as usize], e.kind, if e.kind & 3 == KIND_DIR { 0 } else { e.size }))
            .collect();
        got.sort();
        assert_eq!(got, [(&b"f.txt"[..], KIND_FILE, 5), (b"link", KIND_LINK, 3), (b"sub", KIND_DIR, 0)]);
        assert!(l.ents.iter().all(|e| e.mtime > 0));
    }

    /// /proc is a virtual filesystem: flagged, never crawled. A plain
    /// folder is crossed into.
    #[test]
    fn virtual_mounts_are_flagged() {
        assert!(is_mount(b"/proc") && !is_mount(b"/usr") && !is_mount(b"/"));
    }

    #[test]
    fn scan_leaf_single_and_multi_child_dirs() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join(format!("fsearch-walk-tree-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("chain/only/leaf")).unwrap();
        std::fs::create_dir_all(root.join("branch/a")).unwrap();
        std::fs::create_dir_all(root.join("branch/b")).unwrap();
        std::fs::create_dir_all(root.join("empty")).unwrap();
        std::fs::write(root.join("chain/only/leaf/f.txt"), b"ok").unwrap();
        std::fs::write(root.join("branch/a/a.txt"), b"1").unwrap();
        std::fs::write(root.join("branch/b/b.txt"), b"2").unwrap();
        let ls = crate::walk::scan(root.as_os_str().as_encoded_bytes(), 4);
        let _ = std::fs::remove_dir_all(&root);
        let idx = crate::index::Index::build(ls, 0, 0, b"/");
        let mut paths = Vec::new();
        let mut buf = Vec::new();
        for i in 1..idx.n {
            idx.path(i, &mut buf);
            paths.push(String::from_utf8_lossy(&buf).into_owned());
        }
        paths.sort();
        assert_eq!(
            paths,
            [
                "/branch",
                "/branch/a",
                "/branch/a/a.txt",
                "/branch/b",
                "/branch/b/b.txt",
                "/chain",
                "/chain/only",
                "/chain/only/leaf",
                "/chain/only/leaf/f.txt",
                "/empty",
            ]
        );
    }
}
