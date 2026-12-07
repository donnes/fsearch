//! The name index: every entry on disk in one flat blob, mmap-able as is.
//!
//! Layout trick: entries are emitted one directory *block* at a time, blocks
//! in depth-first order. So every directory's children are contiguous (and
//! sorted, for path lookup), and every directory's whole subtree is the single
//! range `dir_start..dir_end`. Scoping a search to a folder is a range bound,
//! not a filter.
//!
//! Names are interned: 7.5M entries share ~2M distinct names, so each name
//! is stored once, and queries score unique names, not entries. Which names
//! can match a query is answered 64 names at a time from per-class bitmaps
//! (see `name_bits`) before any name is read.
//!
//! The per-entry arrays are bit-packed and read in place from the map: at
//! the bits their largest value needs (`Bits`), in runs of 64 from a base
//! (`Runs`), and parents as one bit per entry (see `parent`).

use crate::walk::{KIND_DIR, KIND_FILE, Listing, NONE};
use memmap2::{Mmap, MmapMut};
use rayon::prelude::*;
use std::collections::HashMap;
use std::io::Write;
use std::path::Path;

const MAGIC: &[u8; 8] = b"FSIDX014";

#[derive(Clone, Copy)]
enum Sec {
    NameBits,
    NameBase,
    NameOff,
    Names,
    EntName,
    Kind,
    Parent,
    ParentRank,
    ParentMap,
    Size,
    Mtime,
    DirEntry,
    DirStart,
    DirLen,
    DirEnd,
    DirPrior,
    DirParent,
    NameEntsOff,
    NameEnts,
    NamePrior,
    NameInfo,
    NameExt,
    Exts,
    Zones,
}
const NSEC: usize = 24;
#[rustfmt::skip]
const SEC_NAMES: [&str; NSEC] = [
    "NameBits", "NameBase", "NameOff", "Names", "EntName", "Kind", "Parent", "ParentRank", "ParentMap", "Size", "Mtime", "DirEntry",
    "DirStart", "DirLen", "DirEnd", "DirPrior", "DirParent", "NameEntsOff", "NameEnts", "NamePrior", "NameInfo", "NameExt", "Exts", "Zones",
];

pub struct Index {
    map: Mmap,
    pub n: usize,
    pub d: usize,
    /// Distinct names.
    pub u: usize,
    names_len: usize,
    /// Words per name bitmap (64 names each), and all bitmaps' words.
    pub words: usize,
    bits_len: usize,
    zones_len: usize,
    ext_slots: usize,
    /// Words of the per-64 `Parent` and `ParentRank` arrays.
    n64: usize,
    /// Entries of `ParentMap`.
    blocks: usize,
    /// Names per NameBase entry: 1 << name_shift; its entries; u + 1.
    name_shift: usize,
    groups: usize,
    u1: usize,
    /// Words in the `Runs` of Size, Mtime, DirEntry, DirStart, DirLen,
    /// DirEnd and DirParent.
    run_words: [usize; 7],
    /// FSEvents id the index is current as of; replay starts here.
    pub event_id: u64,
    /// Wall-clock second the index is known complete as of (0: unknown).
    /// If FSEvents history from `event_id` is gone, folders changed since
    /// then are what needs relisting.
    pub synced_at: u32,
    off: [usize; NSEC],
    plan: std::sync::OnceLock<MemoPlan>,
    class_counts: [std::sync::atomic::AtomicU32; CLASSES],
    double_counts: [std::sync::atomic::AtomicU32; CLASSES],
    counts: std::sync::OnceLock<[[u32; CLASSES]; 2]>,
    top_prior: std::sync::OnceLock<i8>,
    max_mtime: std::sync::OnceLock<u32>,
    by_key: std::sync::OnceLock<ByKey>,
}

/// A packed name starts with this, which no UTF-8 name does; then its
/// segments: 1..=0x7F, that many bytes as is; 0x80 + k - 1 (k <= 64), k
/// lowercase hex digits two to a byte; 0xC0 + k - 1 (k <= 62), uppercase;
/// 0xFE / 0xFF, a lowercase / uppercase UUID in 16 bytes.
const PACKED: u8 = 0xFF;
/// Hex runs at least this long are packed (shorter ones may be words).
const HEX_RUN: usize = 16;

/// A distinct name's text: read in place, or unpacked.
pub enum Name<'a> {
    /// The name, and the map from it on (see `wide`).
    Raw(&'a [u8], &'a [u8]),
    /// Unpacked (then zeros to 64 bytes), and its length.
    Unpacked(Vec<u8>, usize),
}

impl std::ops::Deref for Name<'_> {
    type Target = [u8];
    #[inline]
    fn deref(&self) -> &[u8] {
        match self {
            Name::Raw(s, _) => s,
            Name::Unpacked(v, n) => &v[..*n],
        }
    }
}

impl Name<'_> {
    /// Its first 64 bytes, if it is no longer: what `query::token_score`
    /// reads whole (masking off what follows the name).
    #[inline]
    pub fn wide(&self) -> Option<&[u8; 64]> {
        match self {
            Name::Raw(s, map) => (s.len() <= 64).then(|| map.get(..64)?.try_into().ok()).flatten(),
            Name::Unpacked(v, n) => (*n <= 64).then(|| v[..64].try_into().unwrap()),
        }
    }
}

const LOWER: &[u8; 16] = b"0123456789abcdef";
const UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// The run of hex digits of one case from `i`: its length, and whether
/// uppercase.
fn hex_run(s: &[u8], i: usize) -> (usize, bool) {
    let (mut k, mut upper) = (0, None);
    while let Some(&c) = s.get(i + k) {
        let u = match c {
            b'0'..=b'9' => None,
            b'a'..=b'f' => Some(false),
            b'A'..=b'F' => Some(true),
            _ => break,
        };
        if u.is_some() && upper.is_some_and(|x| Some(x) != u) {
            break;
        }
        upper = upper.or(u);
        k += 1;
    }
    (k, upper == Some(true))
}

/// A UUID (8-4-4-4-12 hex digits of one case) at `i`: whether uppercase.
fn uuid_at(s: &[u8], i: usize) -> Option<bool> {
    let u = s.get(i..i + 36)?;
    let dash = |j: usize| matches!(j, 8 | 13 | 18 | 23);
    let (mut lower, mut upper) = (true, true);
    for (j, &c) in u.iter().enumerate() {
        if dash(j) {
            if c != b'-' {
                return None;
            }
        } else {
            lower &= c.is_ascii_digit() || (b'a'..=b'f').contains(&c);
            upper &= c.is_ascii_digit() || (b'A'..=b'F').contains(&c);
        }
    }
    if lower {
        Some(false)
    } else if upper {
        Some(true)
    } else {
        None
    }
}

/// Hex digits `d` two to a byte (the last high nibble alone if odd).
fn put_nibbles(out: &mut Vec<u8>, d: &[u8]) {
    let nib = |c: u8| (c as char).to_digit(16).unwrap() as u8;
    for p in d.chunks(2) {
        out.push(nib(p[0]) << 4 | p.get(1).map_or(0, |&c| nib(c)));
    }
}

/// Append name `s` packed, if it has a hash-like run (hex digits of one
/// case, HEX_RUN or more; a UUID) and packing makes it shorter.
fn pack_name(s: &[u8], out: &mut Vec<u8>) -> bool {
    if s.len() < HEX_RUN {
        return false;
    }
    let start = out.len();
    out.push(PACKED);
    let (mut i, mut lit, mut any) = (0, 0, false);
    let flush = |out: &mut Vec<u8>, from: usize, to: usize| {
        for c in s[from..to].chunks(0x7F) {
            out.push(c.len() as u8);
            out.extend_from_slice(c);
        }
    };
    while i < s.len() {
        if let Some(upper) = uuid_at(s, i) {
            flush(out, lit, i);
            out.push(if upper { 0xFF } else { 0xFE });
            let digits: Vec<u8> = s[i..i + 36].iter().copied().filter(|&c| c != b'-').collect();
            put_nibbles(out, &digits);
            (i, lit, any) = (i + 36, i + 36, true);
            continue;
        }
        let (k, upper) = hex_run(s, i);
        if k >= HEX_RUN {
            flush(out, lit, i);
            for c in s[i..i + k].chunks(if upper { 62 } else { 64 }) {
                out.push(if upper { 0xC0 } else { 0x80 } + c.len() as u8 - 1);
                put_nibbles(out, c);
            }
            (i, lit, any) = (i + k, i + k, true);
            continue;
        }
        i += k.max(1);
    }
    flush(out, lit, s.len());
    if !any || out.len() - start >= s.len() {
        out.truncate(start);
        return false;
    }
    true
}

const HEX_LOWER: [[u8; 2]; 256] = {
    let mut t = [[0u8; 2]; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = [LOWER[i >> 4], LOWER[i & 15]];
        i += 1;
    }
    t
};
const HEX_UPPER: [[u8; 2]; 256] = {
    let mut t = [[0u8; 2]; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = [UPPER[i >> 4], UPPER[i & 15]];
        i += 1;
    }
    t
};

fn unpack_into(p: &[u8], v: &mut Vec<u8>) -> usize {
    v.clear();
    let mut i = 0;
    while i < p.len() {
        let h = p[i] as usize;
        i += 1;
        let (k, table, uuid) = match h {
            0..=0x7F => {
                v.extend_from_slice(&p[i..i + h]);
                i += h;
                continue;
            }
            0x80..=0xBF => (h - 0x7F, &HEX_LOWER, false),
            0xC0..=0xFD => (h - 0xBF, &HEX_UPPER, false),
            _ => (32, if h == 0xFE { &HEX_LOWER } else { &HEX_UPPER }, true),
        };
        if uuid {
            let b = &p[i..i + 16];
            let mut out = [0u8; 36];
            let mut dst = 0;
            for j in 0..16 {
                if matches!(j, 4 | 6 | 8 | 10) {
                    out[dst] = b'-';
                    dst += 1;
                }
                let pair = table[b[j] as usize];
                out[dst] = pair[0];
                out[dst + 1] = pair[1];
                dst += 2;
            }
            v.extend_from_slice(&out);
            i += 16;
            continue;
        }
        let pairs = k / 2;
        v.reserve(k);
        let dst = v.spare_capacity_mut();
        for (j, &b) in p[i..i + pairs].iter().enumerate() {
            let pair = table[b as usize];
            dst[j * 2].write(pair[0]);
            dst[j * 2 + 1].write(pair[1]);
        }
        let mut written = pairs * 2;
        if k & 1 != 0 {
            dst[written].write(table[p[i + pairs] as usize][0]);
            written += 1;
        }
        // Safety: we reserved at least `k == written` bytes and initialized `dst[..written]`.
        unsafe { v.set_len(v.len() + written) };
        i += k.div_ceil(2);
    }
    let n = v.len();
    if n < 64 {
        v.resize(64, 0);
    }
    n
}

/// A packed name's text (see `PACKED`), zeros after it to 64 bytes.
fn unpack(p: &[u8]) -> Name<'static> {
    let mut v = Vec::with_capacity(2 * p.len() + 64);
    let n = unpack_into(p, &mut v);
    Name::Unpacked(v, n)
}

/// Per distinct name, what bounds its score for one fuzzy token without
/// reading the name (see `query::Searcher::ranked`).
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct NameInfo {
    /// The best location prior among the name's folders, plus the best rank
    /// tweak its flags allow, less the length penalty.
    pub key: i8,
    /// Length past a leading dot (at most 255).
    pub len: u8,
    /// Stem length (up to the last dot) past a leading dot (at most 255).
    pub stem: u8,
    /// First byte past a leading dot, ASCII-folded.
    pub head: u8,
}

/// The names with the highest `NameInfo::key`, best first: every name whose
/// key is at least `cover`, and how many have each key from `cover` up.
pub struct ByKey {
    pub cover: i32,
    pub list: Vec<(i8, u32)>,
    pub counts: Vec<u32>,
    /// Per `NameInfo::head`: its names in `list`, in order.
    pub heads: Vec<Vec<u32>>,
    /// Per `NameInfo::head`: the names whose length or stem is at most
    /// SHORT, the ones a token that short can match whole.
    pub short: Vec<Vec<u32>>,
}

/// See `ByKey::short`.
pub const SHORT: usize = 3;

/// How to fold per-dir data down the tree in parallel (see `memo_plan`).
pub struct MemoPlan {
    /// Dirs to do one by one, parents first.
    pub upper: Vec<u32>,
    /// (dir, its descendants' id range): the range's parents are the dir or
    /// inside the range, so each runs on its own once `upper` is done.
    pub chunks: Vec<(u32, std::ops::Range<u32>)>,
}

/// A typed view of one section of `self.map`, `self.$len` long. Shared with
/// content segments, which use the same file layout (see `layout`).
macro_rules! sec {
    ($name:ident, $s:expr, $t:ty, $len:ident) => {
        pub fn $name(&self) -> &[$t] {
            unsafe { std::slice::from_raw_parts(self.map.as_ptr().add(self.off[$s as usize]) as *const $t, self.$len) }
        }
    };
}
pub(crate) use sec;

/// A reader of value `i` of a `Runs` section.
macro_rules! runs {
    ($name:ident, $s:expr) => {
        #[inline]
        pub fn $name(&self, i: usize) -> u32 {
            self.runs($s).get(i)
        }
    };
}

impl Index {
    // Per distinct name: the name bitmaps (see `bitmap`); where its text
    // starts in `names` (see `name_span`): a u32 per 2^name_shift names (32
    // unless names that long overflow a u16) and a u16 past it per name.
    sec!(name_bits, Sec::NameBits, u64, bits_len);
    sec!(name_base, Sec::NameBase, u32, groups);
    sec!(name_off, Sec::NameOff, u16, u1);
    sec!(names, Sec::Names, u8, names_len);

    /// Entry `i`'s name id.
    #[inline]
    pub fn ent_name(&self, i: usize) -> u32 {
        self.ent_names().get(i)
    }

    /// Every entry's name id, for passes over many.
    #[inline]
    pub fn ent_names(&self) -> Bits<'_> {
        self.bits(Sec::EntName, width(self.u))
    }

    /// Entry `i`'s kind: walk::KIND_* | walk::FLAG_*.
    #[inline]
    pub fn kind(&self, i: usize) -> u8 {
        self.bits(Sec::Kind, 4).get(i) as u8
    }

    // Entry i's size as `enc_size` has it (see `size_of`), and mtime.
    runs!(size_raw, Sec::Size);
    runs!(mtime, Sec::Mtime);

    // Which entries start a block of children (bit i % 64 of word i / 64;
    // entry 0, the root, counts as one), and per word the starts before it.
    sec!(parent_bits, Sec::Parent, u64, n64);
    sec!(parent_rank, Sec::ParentRank, u32, n64);

    /// Dir id of entry `i`'s parent (0 for the root): the dir whose block
    /// holds it.
    #[inline]
    pub fn parent(&self, i: usize) -> u32 {
        self.bits(Sec::ParentMap, width(self.d)).get(self.block_of(i))
    }

    /// Which block holds entry `i`: blocks are numbered in entry order by
    /// the starts up to `i`, and ParentMap holds each one's dir.
    #[inline]
    fn block_of(&self, i: usize) -> usize {
        let (w, r) = (self.parent_bits()[i / 64], self.parent_rank()[i / 64]);
        (r + (w << (63 - i % 64)).count_ones()) as usize - 1
    }

    /// Entries `a..b` a block at a time, each run with its parent: a pass
    /// over many entries reads each parent once.
    pub fn blocks(&self, a: usize, b: usize) -> impl Iterator<Item = (std::ops::Range<usize>, u32)> + '_ {
        let (bits, map) = (self.parent_bits(), self.bits(Sec::ParentMap, width(self.d)));
        let (mut i, mut k) = (a, if a < b { self.block_of(a) } else { 0 });
        std::iter::from_fn(move || {
            if i >= b {
                return None;
            }
            // The next block start after i.
            let (mut w, mut m) = ((i + 1) / 64, bits.get((i + 1) / 64).map_or(0, |&x| x & (!0 << ((i + 1) % 64))));
            while m == 0 && w * 64 + 64 < b {
                w += 1;
                m = bits[w];
            }
            let end = if m == 0 { b } else { (w * 64 + m.trailing_zeros() as usize).min(b) };
            let run = (i..end, map.get(k));
            (i, k) = (end, k + 1);
            Some(run)
        })
    }

    // Per dir: its entry (ascending, so parents precede children), block of
    // children (start, length), end of its whole subtree, location prior,
    // parent dir.
    runs!(dir_entry, Sec::DirEntry);
    runs!(dir_start, Sec::DirStart);
    runs!(dir_len, Sec::DirLen);
    runs!(dir_end, Sec::DirEnd);
    sec!(dir_prior, Sec::DirPrior, i8, d);
    runs!(dir_parent, Sec::DirParent);

    /// Every dir's entry, for walks over many.
    pub fn dir_entries(&self) -> Runs<'_> {
        self.runs(Sec::DirEntry)
    }

    /// Every dir's parent, for walks over many.
    pub fn dir_parents(&self) -> Runs<'_> {
        self.runs(Sec::DirParent)
    }
    /// The entries named `k` (best location prior first): a selective query
    /// visits only these instead of every entry.
    #[inline]
    pub fn ents(&self, k: u32) -> impl ExactSizeIterator<Item = u32> + '_ {
        let (off, ne) = (self.bits(Sec::NameEntsOff, width(self.n + 1)), self.bits(Sec::NameEnts, width(self.n)));
        (off.get(k as usize) as usize..off.get(k as usize + 1) as usize).map(move |j| ne.get(j))
    }

    // Per distinct name, the highest location prior among the folders
    // holding it: bounds what any entry with the name can score.
    sec!(name_prior, Sec::NamePrior, i8, u);
    // Per distinct name, what bounds its score without reading it.
    sec!(name_info, Sec::NameInfo, NameInfo, u);
    // Per distinct name, its extension as an `ext_table` slot: 0 none, 255
    // one not in the table.
    sec!(name_ext, Sec::NameExt, u8, u);
    // The EXT_SLOTS most common extensions among the names, lowercased: slot
    // i is `[len, bytes..]` (slot 0 and 255 unused).
    sec!(ext_table, Sec::Exts, [u8; 16], ext_slots);

    /// The `name_ext` slot of extension `e` (lowercase): 255 if it is not
    /// in the table (names with such an extension have to be read).
    pub fn ext_slot(&self, e: &[u8]) -> u8 {
        let t = self.ext_table();
        (1..255).find(|&i| t[i][0] as usize == e.len() && &t[i][1..1 + e.len()] == e).unwrap_or(255) as u8
    }
    // Per ZONE entries: what a filter on size, mtime or kind can skip.
    sec!(zones, Sec::Zones, Zone, zones_len);

    /// Name bitmap `b` (see `BM_FIRST` and on): bit `k % 64` of word `k / 64`
    /// is set when name `k` has the property.
    pub fn bitmap(&self, b: usize) -> &[u64] {
        &self.name_bits()[b * self.words..][..self.words]
    }

    /// How many names have each char class: a query checks rare ones first.
    pub fn class_counts(&self) -> &[u32; CLASSES] {
        &self.all_counts()[0]
    }

    /// How many names have each char class at least twice.
    pub fn double_counts(&self) -> &[u32; CLASSES] {
        &self.all_counts()[1]
    }

    fn all_counts(&self) -> &[[u32; CLASSES]; 2] {
        self.counts.get_or_init(|| [std::array::from_fn(|c| self.class_count(c)), std::array::from_fn(|c| self.double_count(c))])
    }

    #[inline]
    pub(crate) fn class_count(&self, c: usize) -> u32 {
        use std::sync::atomic::Ordering::Relaxed;
        let v = self.class_counts[c].load(Relaxed);
        if v != u32::MAX {
            return v;
        }
        let n = {
            #[cfg(target_arch = "x86_64")]
            if std::arch::is_x86_feature_detected!("popcnt") {
                unsafe { self.count_union_popcnt(c) }
            } else {
                self.bitmap(BM_FIRST + c).iter().zip(self.bitmap(BM_SECOND + c)).map(|(a, b)| (a | b).count_ones()).sum()
            }
            #[cfg(not(target_arch = "x86_64"))]
            {
                self.bitmap(BM_FIRST + c).iter().zip(self.bitmap(BM_SECOND + c)).map(|(a, b)| (a | b).count_ones()).sum()
            }
        };
        self.class_counts[c].store(n, Relaxed);
        n
    }

    #[inline]
    pub(crate) fn double_count(&self, c: usize) -> u32 {
        use std::sync::atomic::Ordering::Relaxed;
        let v = self.double_counts[c].load(Relaxed);
        if v != u32::MAX {
            return v;
        }
        let n = {
            #[cfg(target_arch = "x86_64")]
            if std::arch::is_x86_feature_detected!("popcnt") {
                unsafe { self.count_single_popcnt(BM_DOUBLE + c) }
            } else {
                self.bitmap(BM_DOUBLE + c).iter().map(|x| x.count_ones()).sum()
            }
            #[cfg(not(target_arch = "x86_64"))]
            {
                self.bitmap(BM_DOUBLE + c).iter().map(|x| x.count_ones()).sum()
            }
        };
        self.double_counts[c].store(n, Relaxed);
        n
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "popcnt")]
    unsafe fn count_union_popcnt(&self, c: usize) -> u32 {
        let (a, b) = (self.bitmap(BM_FIRST + c), self.bitmap(BM_SECOND + c));
        let mut s = 0u32;
        for (&x, &y) in a.iter().zip(b) {
            s += (x | y).count_ones();
        }
        s
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "popcnt")]
    unsafe fn count_single_popcnt(&self, bm: usize) -> u32 {
        let mut s = 0u32;
        for &x in self.bitmap(bm) {
            s += x.count_ones();
        }
        s
    }

    /// The highest `name_prior`.
    pub fn top_prior(&self) -> i8 {
        *self.top_prior.get_or_init(|| self.name_prior().iter().copied().max().unwrap_or(0))
    }

    pub(crate) fn max_mtime(&self) -> u32 {
        *self.max_mtime.get_or_init(|| self.zones().iter().map(|z| z.max_mtime).max().unwrap_or(0))
    }

    /// The names with the highest keys (see `ByKey`).
    pub fn by_key(&self) -> &ByKey {
        self.by_key.get_or_init(|| {
            const WANT: usize = 1 << 14;
            let info = self.name_info();
            let mut count = [0usize; 256];
            for x in info {
                count[(x.key as i32 + 128) as usize] += 1;
            }
            // The lowest key such that all names at or above it fit.
            let (mut cover, mut n) = (i8::MAX as i32 + 1, 0);
            while cover > i8::MIN as i32 && n + count[(cover - 1 + 128) as usize] <= WANT {
                cover -= 1;
                n += count[(cover + 128) as usize];
            }
            let mut at = [0usize; 256];
            let mut acc = 0usize;
            for key in (cover..=i8::MAX as i32).rev() {
                let b = (key + 128) as usize;
                at[b] = acc;
                acc += count[b];
            }
            let mut list = vec![(0i8, 0u32); acc];
            let mut short = vec![Vec::new(); 256];
            for (k, x) in info.iter().enumerate() {
                if x.key as i32 >= cover {
                    let b = (x.key as i32 + 128) as usize;
                    list[at[b]] = (x.key, k as u32);
                    at[b] += 1;
                }
                if x.len as usize <= SHORT || x.stem as usize <= SHORT {
                    short[x.head as usize].push(k as u32);
                }
            }
            let mut heads = vec![Vec::new(); 256];
            for &(_, k) in &list {
                heads[info[k as usize].head as usize].push(k);
            }
            let counts = (cover..=i8::MAX as i32).map(|k| count[(k + 128) as usize] as u32).collect();
            ByKey { cover, list, counts, heads, short }
        })
    }

    /// Name `id`'s text: in place, or unpacked (see `pack_name`).
    pub fn uname(&self, id: u32) -> Name<'_> {
        let (a, b) = self.name_span(id);
        let s = &self.names()[a..b];
        if s.first() == Some(&PACKED) {
            return unpack(&s[1..]);
        }
        let at = self.off[Sec::Names as usize] + a;
        Name::Raw(s, &self.map[at..])
    }

    #[inline]
    pub(crate) fn uname_into<'a>(&'a self, id: u32, buf: &'a mut Vec<u8>) -> (&'a [u8], Option<&'a [u8; 64]>) {
        let (a, b) = self.name_span(id);
        let s = &self.names()[a..b];
        if s.first() != Some(&PACKED) {
            let at = self.off[Sec::Names as usize] + a;
            let wide = (s.len() <= 64).then(|| self.map[at..].get(..64)?.try_into().ok()).flatten();
            return (s, wide);
        }
        let n = unpack_into(&s[1..], buf);
        (&buf[..n], (n <= 64).then(|| buf[..64].try_into().unwrap()))
    }

    #[inline]
    fn name_span(&self, id: u32) -> (usize, usize) {
        let (base, off) = (self.name_base(), self.name_off());
        let o = |k: usize| base[k >> self.name_shift] as usize + off[k] as usize;
        (o(id as usize), o(id as usize + 1))
    }

    pub fn name(&self, i: usize) -> Name<'_> {
        self.uname(self.ent_name(i))
    }

    pub fn size_of(&self, i: usize) -> u64 {
        dec_size(self.size_raw(i))
    }

    #[inline]
    fn bits(&self, s: Sec, w: u32) -> Bits<'_> {
        Bits { p: &self.map[self.off[s as usize]..], w }
    }

    #[inline]
    fn runs(&self, s: Sec) -> Runs<'_> {
        Runs(&self.map[self.off[s as usize]..])
    }

    /// Each section's name and bytes.
    pub fn sections(&self) -> Vec<(&'static str, usize)> {
        SEC_NAMES.into_iter().zip(section_lens(self.n, self.d, self.u, self.names_len, self.blocks, self.name_shift, self.run_words)).collect()
    }

    pub fn dir_of(&self, entry: u32) -> Option<u32> {
        let k = self.dirs_before(entry);
        (k < self.d && self.dir_entry(k) == entry).then_some(k as u32)
    }

    /// How many dirs have their entry before `e`. Entries ascend, so each
    /// run's minimum is its first: search those, then the one run.
    pub fn dirs_before(&self, e: u32) -> usize {
        let de = self.runs(Sec::DirEntry);
        let r = first_not(self.d.div_ceil(64), |r| de.min(r) < e);
        let at = r.saturating_sub(1) * 64;
        at + first_not((self.d - at).min(64), |j| de.get(at + j) < e)
    }

    pub fn children(&self, d: u32) -> std::ops::Range<usize> {
        let s = self.dir_start(d as usize) as usize;
        s..s + self.dir_len(d as usize) as usize
    }

    /// Dir ids of `k`'s strict descendants: one contiguous range, since dir
    /// ids follow entry order and a subtree's entries are contiguous.
    pub fn descendants(&self, k: u32) -> std::ops::Range<u32> {
        let (s, e) = (self.dir_start(k as usize), self.dir_end(k as usize));
        self.dirs_before(s) as u32..self.dirs_before(e) as u32
    }

    /// Split the dir tree for parallel top-down folding: subtrees of at most
    /// ~4k dirs become chunks; the children of bigger dirs go in `upper`.
    pub fn memo_plan(&self) -> &MemoPlan {
        self.plan.get_or_init(|| {
            const CHUNK: u32 = 4096;
            let mut p = MemoPlan { upper: Vec::new(), chunks: Vec::new() };
            let mut big = vec![0u32];
            while let Some(k) = big.pop() {
                // k's child dirs: the dirs whose entry is in k's children block.
                // Their subtrees follow that block one after another (blocks
                // go out depth first), so each one's dirs come right after the
                // previous one's.
                let (s, l) = (self.dir_start(k as usize), self.dir_len(k as usize));
                let kids = self.dirs_before(s) as u32..self.dirs_before(s + l) as u32;
                let mut from = kids.end;
                for c in kids {
                    p.upper.push(c);
                    let r = from..self.dirs_before(self.dir_end(c as usize)) as u32;
                    from = r.end;
                    if r.end - r.start > CHUNK {
                        big.push(c)
                    } else if r.start < r.end {
                        p.chunks.push((c, r))
                    }
                }
            }
            p.chunks.sort_by_key(|c| c.1.start);
            p
        })
    }

    pub fn path(&self, i: usize, out: &mut Vec<u8>) {
        out.clear();
        if i == 0 {
            out.push(b'/');
            return;
        }
        // The entries from i up: the walk goes folder to parent folder (one
        // dependent load a level); their entries and names load alongside.
        let mut chain = [0u32; 256];
        chain[0] = i as u32;
        let (mut k, mut d) = (1, self.parent(i));
        while d != 0 && k < chain.len() {
            chain[k] = self.dir_entry(d as usize);
            k += 1;
            d = self.dir_parent(d as usize);
        }
        // Deeper than that (rare): the folders above, first.
        if d != 0 {
            self.path(self.dir_entry(d as usize) as usize, out);
        }
        for &e in chain[..k].iter().rev() {
            out.push(b'/');
            out.extend_from_slice(&self.name(e as usize));
        }
    }

    /// The folders holding a regular file called `name`. (A name is stored
    /// once: its id is found first, then the entries that carry it.)
    pub fn holding(&self, name: &[u8]) -> Vec<Vec<u8>> {
        if self.u == 0 || name.is_empty() {
            return Vec::new();
        }
        let want = NameInfo::of(name, 0);
        let info = self.name_info();
        let (a, b) = name.split_at(name.len() / 2);
        let (ma, mb) = (char_mask(a), char_mask(b));
        let mut bms: Vec<&[u64]> = Vec::new();
        bms.push(self.bitmap(BM_START + start_hash(want.head)));
        for c in 0..CLASSES {
            if ma & (1 << c) != 0 {
                bms.push(self.bitmap(BM_FIRST + c));
            }
            if mb & (1 << c) != 0 {
                bms.push(self.bitmap(BM_SECOND + c));
            }
        }
        let mut nbuf = Vec::new();
        let mut found = None;
        'outer: for w in 0..self.words {
            let mut m = !0u64;
            for bm in &bms {
                m &= bm[w];
                if m == 0 {
                    continue 'outer;
                }
            }
            while m != 0 {
                let k = w * 64 + m.trailing_zeros() as usize;
                m &= m - 1;
                if k < self.u && info[k].len == want.len && info[k].head == want.head && self.uname_into(k as u32, &mut nbuf).0 == name {
                    found = Some(k as u32);
                    break 'outer;
                }
            }
        }
        let Some(id) = found else { return Vec::new() };
        let (mut path, mut out) = (Vec::new(), Vec::new());
        for i in self.ents(id).map(|i| i as usize).filter(|&i| self.kind(i) & 3 == KIND_FILE) {
            self.path(i, &mut path);
            path.truncate(path.iter().rposition(|&b| b == b'/').unwrap_or(0).max(1));
            out.push(path.clone());
        }
        out
    }

    /// Resolve an absolute path to its entry.
    pub fn lookup(&self, path: &[u8]) -> Option<u32> {
        let mut e = 0u32;
        for comp in path.split(|&b| b == b'/').filter(|c| !c.is_empty()) {
            let r = self.children(self.dir_of(e)?);
            let (mut lo, mut hi) = (r.start, r.end);
            while lo < hi {
                let mid = (lo + hi) / 2;
                if *self.name(mid) < *comp { lo = mid + 1 } else { hi = mid }
            }
            e = if lo < r.end && *self.name(lo) == *comp {
                lo as u32
            } else {
                // APFS is case-insensitive by default; callers may not be.
                r.clone().find(|&c| self.name(c).eq_ignore_ascii_case(comp))? as u32
            };
        }
        Some(e)
    }

    /// Lay listings out as blocks in DFS order and compute everything derived.
    /// Listing id 0 is the root ("/").
    pub fn build(mut ls: Vec<Listing>, event_id: u64, synced_at: u32, home: &[u8]) -> Index {
        ls.par_iter_mut().for_each(|l| {
            let names = &l.names;
            l.ents.sort_unstable_by(|a, b| {
                names[a.name_off as usize..][..a.name_len as usize].cmp(&names[b.name_off as usize..][..b.name_len as usize])
            })
        });
        let max_id = ls.iter().map(|l| l.id).max().unwrap_or(0) as usize;
        let mut by_id = vec![NONE; max_id + 1];
        for (i, l) in ls.iter().enumerate() {
            by_id[l.id as usize] = i as u32;
        }
        let n_max = 1 + ls.iter().map(|l| l.ents.len()).sum::<usize>();
        let names_max: usize = ls.iter().map(|l| l.names.len()).sum();

        // Pass 1: DFS layout into plain vectors (sizes are only upper bounds
        // until unreachable listings are known).
        let mut name_off = vec![0u32; n_max];
        let mut name_len = vec![0u16; n_max];
        let mut kind = vec![0u8; n_max];
        let mut parent = vec![0u32; n_max];
        let mut enc = vec![0u32; n_max]; // sizes as stored (`enc_size`)
        let mut mtime = vec![0u32; n_max];
        let mut names = Vec::with_capacity(names_max);
        kind[0] = KIND_DIR;
        let mut pos = 1usize;
        let mut blocks: Vec<(u32, u32, u32)> = Vec::with_capacity(ls.len()); // (dir entry, start, len)
        let mut stack: Vec<(u32, u32)> = vec![(0, by_id[0])];
        let mut kids: Vec<(u32, u32)> = Vec::new();
        while let Some((e, li)) = stack.pop() {
            // Taken, so each listing is freed once its block is laid out
            // rather than all of them sitting beside these arrays to the end.
            let l = std::mem::take(&mut ls[li as usize]);
            let start = pos;
            kids.clear();
            for r in &l.ents {
                name_off[pos] = names.len() as u32;
                name_len[pos] = r.name_len;
                names.extend_from_slice(&l.names[r.name_off as usize..][..r.name_len as usize]);
                kind[pos] = r.kind;
                enc[pos] = enc_size(r.size);
                mtime[pos] = r.mtime;
                parent[pos] = e; // entry index for now, converted below
                if let Some(&li) = by_id.get(r.child as usize).filter(|&&li| li != NONE) {
                    kids.push((pos as u32, li));
                }
                pos += 1;
            }
            blocks.push((e, start as u32, (pos - start) as u32));
            stack.extend(kids.iter().rev());
        }
        drop(ls);
        let n = pos;
        blocks.sort_unstable();
        let d = blocks.len();
        let mut dir_of = vec![NONE; n];
        for (k, b) in blocks.iter().enumerate() {
            dir_of[b.0 as usize] = k as u32;
        }
        parent[..n].par_iter_mut().for_each(|p| *p = dir_of[*p as usize]);
        parent[0] = 0;
        drop(dir_of);

        // Intern names in entry order using parallel pre-hashing + flat open-addressed table.
        let hashes: Vec<u64> = (0..n)
            .into_par_iter()
            .with_min_len(1 << 14)
            .map(|i| {
                let nm = &names[name_off[i] as usize..][..name_len[i] as usize];
                fast_hash(nm)
            })
            .collect();
        let mut cap = (n / 2).next_power_of_two().max(64);
        let mut mask = cap - 1;
        let mut table = vec![0u64; cap];
        let mut ent_name = vec![0u32; n];
        let mut uoff = Vec::with_capacity(n / 3 + 1);
        uoff.push(0u32);
        let mut unames: Vec<u8> = Vec::with_capacity(names.len() / 2);
        let mut u = 0usize;
        for i in 0..n {
            let nm = &names[name_off[i] as usize..][..name_len[i] as usize];
            let h = hashes[i];
            let tag = h & !0xFFFF_FFFFu64;
            let mut slot = h as usize & mask;
            let id = loop {
                let cur = table[slot];
                if cur == 0 {
                    let id = u as u32;
                    table[slot] = tag | (id as u64 + 1);
                    u += 1;
                    unames.extend_from_slice(nm);
                    uoff.push(unames.len() as u32);
                    if u * 10 >= cap * 7 {
                        cap *= 2;
                        mask = cap - 1;
                        table = vec![0u64; cap];
                        for uid in 0..u {
                            let uh = fast_hash(&unames[uoff[uid] as usize..uoff[uid + 1] as usize]);
                            let mut s = uh as usize & mask;
                            while table[s] != 0 {
                                s = (s + 1) & mask;
                            }
                            table[s] = (uh & !0xFFFF_FFFFu64) | (uid as u64 + 1);
                        }
                    }
                    break id;
                }
                if (cur & !0xFFFF_FFFFu64) == tag {
                    let uid = (cur as u32 - 1) as usize;
                    if &unames[uoff[uid] as usize..uoff[uid + 1] as usize] == nm {
                        break uid as u32;
                    }
                }
                slot = (slot + 1) & mask;
            };
            ent_name[i] = id;
        }
        drop((hashes, table));
        // The names as stored: hash-like runs packed in parallel chunks.
        const PACK_CHUNK: usize = 4096;
        let packed_chunks: Vec<(Vec<u8>, Vec<u32>)> = (0..u.div_ceil(PACK_CHUNK))
            .into_par_iter()
            .map(|c| {
                let a = c * PACK_CHUNK;
                let b = (a + PACK_CHUNK).min(u);
                let mut buf = Vec::with_capacity((uoff[b] - uoff[a]) as usize);
                let mut lens = Vec::with_capacity(b - a);
                for k in a..b {
                    let nm = &unames[uoff[k] as usize..uoff[k + 1] as usize];
                    let before = buf.len();
                    if !pack_name(nm, &mut buf) {
                        buf.extend_from_slice(nm);
                    }
                    lens.push((buf.len() - before) as u32);
                }
                (buf, lens)
            })
            .collect();
        let stored_len: usize = packed_chunks.iter().map(|(b, _)| b.len()).sum();
        let mut soff = Vec::with_capacity(u + 1);
        soff.push(0u32);
        for (_, lens) in &packed_chunks {
            for &l in lens {
                soff.push(*soff.last().unwrap() + l);
            }
        }
        let words = u.div_ceil(64);
        // Each 64-name block's word of every bitmap, transposed directly into the mmap below.
        let mut by_block = vec![0u64; words * NBITMAPS];
        by_block.par_chunks_mut(NBITMAPS).enumerate().for_each(|(w, out)| {
            for k in w * 64..(w * 64 + 64).min(u) {
                for b in name_bitmaps(&unames[uoff[k] as usize..uoff[k + 1] as usize]) {
                    out[b] |= 1 << (k % 64);
                }
            }
        });
        enc.truncate(n);
        // Entries grouped by name (counting sort keeps them ascending).
        let mut ne_off = vec![0u32; u + 1];
        for &id in &ent_name {
            ne_off[id as usize + 1] += 1;
        }
        for k in 0..u {
            ne_off[k + 1] += ne_off[k];
        }
        let mut fill = ne_off[..u].to_vec();
        let mut ne = vec![0u32; n];
        for (i, &id) in ent_name.iter().enumerate() {
            ne[fill[id as usize] as usize] = i as u32;
            fill[id as usize] += 1;
        }
        drop(fill);

        // Subtree end: own block end, folded upward (children have larger ids).
        let dir_entry: Vec<u32> = blocks.iter().map(|b| b.0).collect();
        let mut end: Vec<u32> = blocks.iter().map(|b| b.1 + b.2).collect();
        for k in (1..d).rev() {
            let p = parent[dir_entry[k] as usize] as usize;
            end[p] = end[p].max(end[k]);
        }
        let comps: Vec<&[u8]> = home.split(|&b| b == b'/').filter(|c| !c.is_empty()).collect();
        let mut prior = vec![0i8; d];
        let mut depth = vec![0u8; d];
        // How many leading components of `home` this dir's path matches;
        // u8::MAX once it diverges.
        let mut hm = vec![0u8; d];
        for k in 1..d {
            let e = dir_entry[k] as usize;
            let p = parent[e] as usize;
            let nm = &names[name_off[e] as usize..][..name_len[e] as usize];
            depth[k] = depth[p].saturating_add(1);
            hm[k] = match hm[p] {
                u8::MAX => u8::MAX,
                h if h as usize >= comps.len() => h,
                h if comps[h as usize] == nm => h + 1,
                _ => u8::MAX,
            };
            let entered_home = hm[k] as usize == comps.len() && (hm[p] as usize) < comps.len();
            let adj = prior_adjust(nm, depth[k]) + if entered_home { 15 } else { 0 };
            prior[k] = (prior[p] as i32 + adj).clamp(-100, 60) as i8;
        }
        drop((names, name_off, name_len));

        // Parent is stored as which entries start a block of children (see
        // `parent`), and per block, in entry order, its dir.
        let (dir_start, dir_len): (Vec<u32>, Vec<u32>) = blocks.iter().map(|b| (b.1, b.2)).unzip();
        drop(blocks);
        let mut starts: Vec<u32> = (0..d as u32).filter(|&k| dir_len[k as usize] > 0).collect();
        starts.sort_unstable_by_key(|&k| dir_start[k as usize]);
        let nblocks = starts.len() + 1;
        let dir_parent: Vec<u32> = dir_entry.iter().map(|&e| parent[e as usize]).collect();
        // Sizes, mtimes and the per-dir arrays go in `Runs`.
        let runs: [&[u32]; 7] = [&enc, &mtime[..n], &dir_entry, &dir_start, &dir_len, &end, &dir_parent];
        let shapes = runs.map(run_shapes);
        let run_words = shapes.each_ref().map(|s| s.iter().map(|r| r.1 as usize).sum());
        // Name offsets in u16s past a u32 per group of names: 32 a group
        // unless names so long that its span overflows a u16.
        let shift = (0..=5).rev().find(|&s| soff.chunks(1 << s).all(|c| c[c.len() - 1] - c[0] <= u16::MAX as u32)).unwrap();

        // Write the blob, freeing each array once its last reader is done:
        // the build's peak is here, the blob beside the arrays it copies.
        let (off, total) = layout(&section_lens(n, d, u, stored_len, nblocks, shift, run_words));
        let mut m = MmapMut::map_anon(total).expect("anon map");
        let at = |s: Sec| off[s as usize]..;
        let put = |m: &mut [u8], v: &[u8]| m[..v.len()].copy_from_slice(v);
        {
            let nb_len = words * NBITMAPS * 8;
            if words > 0 {
                m[off[Sec::NameBits as usize]..off[Sec::NameBits as usize] + nb_len].par_chunks_mut(words * 8).enumerate().for_each(|(b, out)| {
                    for w in 0..words {
                        out[w * 8..w * 8 + 8].copy_from_slice(&by_block[w * NBITMAPS + b].to_ne_bytes());
                    }
                });
            }
        }
        drop(by_block);
        put(&mut m[at(Sec::NameBase)], as_bytes(&soff.iter().step_by(1 << shift).copied().collect::<Vec<_>>()));
        put(&mut m[at(Sec::NameOff)], as_bytes(&soff.iter().enumerate().map(|(k, &o)| (o - soff[k >> shift << shift]) as u16).collect::<Vec<_>>()));
        {
            let mut dest = &mut m[off[Sec::Names as usize]..off[Sec::Names as usize] + stored_len];
            let mut pairs: Vec<(&[u8], &mut [u8])> = Vec::with_capacity(packed_chunks.len());
            for (buf, _) in &packed_chunks {
                let (mine, tail) = dest.split_at_mut(buf.len());
                pairs.push((buf.as_slice(), mine));
                dest = tail;
            }
            pairs.into_par_iter().for_each(|(src, dst)| dst.copy_from_slice(src));
        }
        drop(packed_chunks);
        put_bits_par(&mut m[at(Sec::EntName)], &ent_name, width(u));
        put_nibbles_par(&mut m[at(Sec::Kind)], &kind[..n]);
        let mut bits = vec![0u64; n.div_ceil(64)];
        for s in std::iter::once(0).chain(starts.iter().map(|&k| dir_start[k as usize])) {
            bits[s as usize / 64] |= 1 << (s % 64);
        }
        let rank: Vec<u32> = bits.iter().scan(0, |c, w| Some(std::mem::replace(c, *c + w.count_ones()))).collect();
        put(&mut m[at(Sec::Parent)], as_bytes(&bits));
        put(&mut m[at(Sec::ParentRank)], as_bytes(&rank));
        put_bits(&mut m[at(Sec::ParentMap)], std::iter::once(0).chain(starts.iter().copied()), width(d));
        drop((bits, rank, starts));
        put_runs_par(&mut m[at(Sec::Size)], &enc, &shapes[0]);
        put_runs_par(&mut m[at(Sec::Mtime)], &mtime[..n], &shapes[1]);
        put(&mut m[at(Sec::Zones)], as_bytes(&zones(&kind[..n], &enc, &mtime[..n])));
        drop((kind, enc, mtime));
        put_runs_par(&mut m[at(Sec::DirEntry)], &dir_entry, &shapes[2]);
        put_runs_par(&mut m[at(Sec::DirStart)], &dir_start, &shapes[3]);
        put_runs_par(&mut m[at(Sec::DirLen)], &dir_len, &shapes[4]);
        put_runs_par(&mut m[at(Sec::DirEnd)], &end, &shapes[5]);
        put_runs_par(&mut m[at(Sec::DirParent)], &dir_parent, &shapes[6]);
        put(&mut m[at(Sec::DirPrior)], as_bytes(&prior));
        drop((dir_entry, dir_start, dir_len, end, dir_parent, shapes));
        // Each name's entries best location prior first (then ascending): a
        // search visiting them can stop at the first that cannot make it.
        // Counting sort already grouped `ne` by `ent_name` (ascending `e`):
        // only sort slices with more than one entry and varying `prior`.
        let mut slices: Vec<(usize, usize, &mut [u32])> = Vec::new();
        let mut rest_ne = ne.as_mut_slice();
        let mut cur_off = 0usize;
        const SORT_CHUNK: usize = 4096;
        let mut k = 0;
        while k < u {
            let end_k = (k + SORT_CHUNK).min(u);
            let end_off = ne_off[end_k] as usize;
            let (mine, tail) = rest_ne.split_at_mut(end_off - cur_off);
            slices.push((k, end_k, mine));
            rest_ne = tail;
            cur_off = end_off;
            k = end_k;
        }
        slices.into_par_iter().for_each(|(a, b, chunk)| {
            let base = ne_off[a] as usize;
            for k in a..b {
                let s = ne_off[k] as usize - base;
                let e = ne_off[k + 1] as usize - base;
                if e - s <= 1 {
                    continue;
                }
                let sl = &mut chunk[s..e];
                let p0 = prior[parent[sl[0] as usize] as usize];
                if sl[1..].iter().any(|&x| prior[parent[x as usize] as usize] != p0) {
                    sl.sort_unstable_by_key(|&x| (std::cmp::Reverse(prior[parent[x as usize] as usize]), x));
                }
            }
        });
        put_bits_par(&mut m[at(Sec::NameEntsOff)], &ne_off, width(n + 1));
        put_bits_par(&mut m[at(Sec::NameEnts)], &ne, width(n));
        let root_name = ent_name.first().copied().unwrap_or(u32::MAX) as usize;
        let name_prior: Vec<i8> = (0..u)
            .into_par_iter()
            .with_min_len(1 << 13)
            .map(|k| {
                let s = ne_off[k] as usize;
                let e = ne_off[k + 1] as usize;
                if s == e {
                    i8::MIN
                } else if k == root_name {
                    ne[s..e].iter().filter(|&&x| x != 0).map(|&x| prior[parent[x as usize] as usize]).max().unwrap_or(i8::MIN)
                } else {
                    prior[parent[ne[s] as usize] as usize]
                }
            })
            .collect();
        drop((ne_off, ne));
        put(&mut m[at(Sec::NamePrior)], as_bytes(&name_prior));
        {
            const NI_SIZE: usize = std::mem::size_of::<NameInfo>();
            let ni_len = u * NI_SIZE;
            m[off[Sec::NameInfo as usize]..off[Sec::NameInfo as usize] + ni_len].par_chunks_mut(NI_SIZE * 4096).enumerate().for_each(|(c, out)| {
                let a = c * 4096;
                let b = (a + 4096).min(u);
                for k in a..b {
                    let ni = NameInfo::of(&unames[uoff[k] as usize..uoff[k + 1] as usize], name_prior[k]);
                    let dst = &mut out[(k - a) * NI_SIZE..(k - a + 1) * NI_SIZE];
                    dst.copy_from_slice(as_bytes(std::slice::from_ref(&ni)));
                }
            });
        }
        let (table, slots) = ext_slots(&unames, &uoff);
        put(&mut m[at(Sec::NameExt)], &slots);
        put(&mut m[at(Sec::Exts)], as_bytes(&table));
        let f: Vec<u64> =
            [n, d, u, stored_len, event_id as usize, synced_at as usize, nblocks, shift].into_iter().chain(run_words).map(|v| v as u64).collect();
        m[..HDR].copy_from_slice(&header(MAGIC, &f));
        Index::from_map(m.make_read_only().unwrap()).unwrap()
    }

    fn from_map(map: Mmap) -> Option<Index> {
        let f = fields::<15>(&map, MAGIC)?.map(|v| v as usize);
        let [n, d, u, names_len, event_id, synced_at, blocks, name_shift, ..] = f;
        let run_words: [usize; 7] = f[8..].try_into().unwrap();
        let (off, total) = layout(&section_lens(n, d, u, names_len, blocks, name_shift, run_words));
        let words = u.div_ceil(64);
        if map.len() < total {
            return None;
        }
        Some(Index {
            n,
            d,
            u,
            names_len,
            words,
            bits_len: words * NBITMAPS,
            zones_len: n.div_ceil(ZONE),
            ext_slots: 256,
            n64: n.div_ceil(64),
            blocks,
            name_shift,
            groups: (u + 1).div_ceil(1 << name_shift),
            u1: u + 1,
            run_words,
            event_id: event_id as u64,
            synced_at: synced_at as u32,
            off,
            map,
            plan: std::sync::OnceLock::new(),
            class_counts: std::array::from_fn(|_| std::sync::atomic::AtomicU32::new(u32::MAX)),
            double_counts: std::array::from_fn(|_| std::sync::atomic::AtomicU32::new(u32::MAX)),
            counts: std::sync::OnceLock::new(),
            top_prior: std::sync::OnceLock::new(),
            max_mtime: std::sync::OnceLock::new(),
            by_key: std::sync::OnceLock::new(),
        })
    }

    /// Write atomically (tmp + rename), stamping the current event id.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let tmp = path.with_extension("tmp");
        let mut f = std::fs::File::create(&tmp)?;
        // The header with the current event id (the rest as built).
        let mut h = self.map[..HDR].to_vec();
        h[8 + 4 * 8..][..16].copy_from_slice(&[self.event_id.to_le_bytes(), (self.synced_at as u64).to_le_bytes()].concat());
        f.write_all(&h)?;
        f.write_all(&self.map[HDR..])?;
        f.sync_data()?;
        std::fs::rename(tmp, path)
    }

    /// The event id a saved index is current as of, from its header alone.
    pub fn saved_event_id(path: &Path) -> Option<u64> {
        use std::io::Read;
        let mut h = [0u8; 56];
        std::fs::File::open(path).ok()?.read_exact(&mut h).ok()?;
        fields::<6>(&h, MAGIC).map(|f| f[4])
    }

    pub fn load(path: &Path) -> Option<Index> {
        let f = std::fs::File::open(path).ok()?;
        Index::from_map(unsafe { Mmap::map(&f) }.ok()?)
    }

    pub fn bytes(&self) -> usize {
        self.map.len()
    }

    /// Fault in the arrays every query scans so the first one is fast; the
    /// rest (sizes, mtimes, dir tables) page in on demand.
    pub fn prefault(&self) {
        let start = self.off[Sec::NameBits as usize];
        let end = self.off[Sec::Size as usize];
        let mut sum = 0u8;
        for i in (start..end).step_by(16 * 1024) {
            sum = sum.wrapping_add(unsafe { std::ptr::read_volatile(self.map.as_ptr().add(i)) });
        }
        std::hint::black_box(sum);
        // Built here rather than by the first search that needs them (~5
        // ms each), which after a compaction would be the next keystroke.
        for c in 0..CLASSES {
            self.class_count(c);
            self.double_count(c);
        }
        self.top_prior();
        self.max_mtime();
        self.by_key();
        self.memo_plan();
    }
}

/// Section files (this index, content segments): a 4 KiB header (magic,
/// then u64 fields), then the sections, each 64-byte aligned.
pub(crate) const HDR: usize = 4096;

pub(crate) fn header(magic: &[u8; 8], fields: &[u64]) -> Vec<u8> {
    let mut h = vec![0u8; HDR];
    h[..8].copy_from_slice(magic);
    for (k, v) in fields.iter().enumerate() {
        h[8 + k * 8..16 + k * 8].copy_from_slice(&v.to_le_bytes());
    }
    h
}

/// The header's fields, if `b` starts with `magic`.
pub(crate) fn fields<const N: usize>(b: &[u8], magic: &[u8; 8]) -> Option<[u64; N]> {
    (b.len() >= 8 + N * 8 && &b[..8] == magic).then(|| std::array::from_fn(|k| u64::from_le_bytes(b[8 + k * 8..16 + k * 8].try_into().unwrap())))
}

/// Section offsets for these lengths, and the file size.
pub(crate) fn layout<const N: usize>(lens: &[usize; N]) -> ([usize; N], usize) {
    let mut off = [0usize; N];
    let mut at = HDR;
    for (k, &l) in lens.iter().enumerate() {
        off[k] = at;
        at = (at + l + 63) & !63;
    }
    (off, at)
}

pub(crate) fn as_bytes<T: Copy>(v: &[T]) -> &[u8] {
    unsafe { std::slice::from_raw_parts(v.as_ptr() as *const u8, std::mem::size_of_val(v)) }
}

/// A name's extension (the bytes after its last dot) as `[len, bytes..]`,
/// lowercased; None if it has no dot or a longer extension.
fn ext_key(name: &[u8]) -> Option<[u8; 16]> {
    let dot = name.iter().rposition(|&b| b == b'.')?;
    let e = &name[dot + 1..];
    if e.len() > 15 {
        return None;
    }
    let mut key = [0u8; 16];
    key[0] = e.len() as u8;
    for (k, &b) in key[1..].iter_mut().zip(e) {
        *k = crate::query::fold(b);
    }
    Some(key)
}

/// The table of the 254 most common extensions among `names` (each at
/// most 15 bytes) and each name's slot in it (see `Index::name_ext`).
pub(crate) fn ext_slots(names: &[u8], off: &[u32]) -> (Vec<[u8; 16]>, Vec<u8>) {
    let name = |k: usize| &names[off[k] as usize..off[k + 1] as usize];
    let count = (0..off.len() - 1)
        .into_par_iter()
        .with_min_len(1 << 16)
        .fold(HashMap::<[u8; 16], u32, Fx>::default, |mut m, k| {
            if let Some(e) = ext_key(name(k)) {
                *m.entry(e).or_default() += 1;
            }
            m
        })
        .reduce(HashMap::default, |mut a, b| {
            for (e, n) in b {
                *a.entry(e).or_default() += n;
            }
            a
        });
    let mut common: Vec<([u8; 16], u32)> = count.into_iter().collect();
    common.sort_by(|(a, m), (b, n)| n.cmp(m).then_with(|| a[1..=a[0] as usize].cmp(&b[1..=b[0] as usize])));
    let mut table = vec![[0u8; 16]; 256];
    let mut slot: HashMap<[u8; 16], u8, Fx> = HashMap::default();
    for (i, (e, _)) in common.into_iter().take(254).enumerate() {
        table[i + 1] = e;
        slot.insert(e, i as u8 + 1);
    }
    let slots = (0..off.len() - 1)
        .into_par_iter()
        .map(|k| {
            let n = name(k);
            match ext_key(n) {
                Some(e) => slot.get(&e).copied().unwrap_or(255),
                None => n.contains(&b'.') as u8 * 255,
            }
        })
        .collect();
    (table, slots)
}

impl NameInfo {
    /// The info of a name whose folders' best location prior is `prior`.
    pub fn of(name: &[u8], prior: i8) -> NameInfo {
        let off = (name.len() > 1 && name[0] == b'.') as usize;
        let stem = name.iter().rposition(|&b| b == b'.').filter(|&p| p > off).unwrap_or(name.len());
        let tweak = 10 + if name.ends_with(b".app") { 25 } else { 0 } - if name.first() == Some(&b'.') { 8 } else { 0 };
        NameInfo {
            key: (prior as i32 + tweak - (name.len() as i32).min(80) / 3).max(i8::MIN as i32) as i8,
            len: (name.len() - off).min(255) as u8,
            stem: (stem - off).min(255) as u8,
            head: name.get(off).map_or(0, |&b| crate::query::fold(b)),
        }
    }
}

/// Section lengths: `blocks` entries in ParentMap, 2^`shift` names per
/// NameBase entry, `w` words in the `Runs` (see `Index::run_words`).
#[rustfmt::skip]
fn section_lens(n: usize, d: usize, u: usize, names_len: usize, blocks: usize, shift: usize, w: [usize; 7]) -> [usize; NSEC] {
    let n64 = n.div_ceil(64);
    let runs = |len: usize, words: usize| (len.div_ceil(64) + 1 + words) * 8 + 8;
    let z = n.div_ceil(ZONE) * std::mem::size_of::<Zone>();
    [
        u.div_ceil(64) * NBITMAPS * 8, (u + 1).div_ceil(1 << shift) * 4, (u + 1) * 2, names_len, bits_len(n, width(u)), bits_len(n, 4),
        n64 * 8, n64 * 4, bits_len(blocks, width(d)), runs(n, w[0]), runs(n, w[1]), runs(d, w[2]), runs(d, w[3]), runs(d, w[4]),
        runs(d, w[5]), d, runs(d, w[6]), bits_len(u + 1, width(n + 1)), bits_len(n, width(n)), u, u * 4, u, 256 * 16, z,
    ]
}

/// The first i below `n` where `before(i)` is false (it holds up to some i).
fn first_not(n: usize, before: impl Fn(usize) -> bool) -> usize {
    let (mut lo, mut hi) = (0, n);
    while lo < hi {
        let mid = (lo + hi) / 2;
        if before(mid) { lo = mid + 1 } else { hi = mid }
    }
    lo
}

/// Bits that hold any value below `n`.
fn width(n: usize) -> u32 {
    usize::BITS - n.saturating_sub(1).leading_zeros()
}

/// `len` values of `w` bits each, end to end from bit 0, read in place: a
/// value is one unaligned 8-byte load (sections holding them end 8 bytes
/// past the bits), a shift and a mask.
#[derive(Clone, Copy)]
pub struct Bits<'a> {
    p: &'a [u8],
    w: u32,
}

impl Bits<'_> {
    #[inline(always)]
    pub fn get(self, i: usize) -> u32 {
        read(self.p, i * self.w as usize, self.w)
    }
}

/// The 8 bytes of `p` from byte `at` on, little-endian (sections of packed
/// values end 8 bytes past their last one).
#[inline(always)]
fn word(p: &[u8], at: usize) -> u64 {
    debug_assert!(at + 8 <= p.len());
    // Unchecked: the hot loops read several values an entry.
    u64::from_le(unsafe { p.as_ptr().add(at).cast::<u64>().read_unaligned() })
}

/// The `w`-bit value at bit `b` of `p`.
#[inline(always)]
fn read(p: &[u8], b: usize, w: u32) -> u32 {
    ((word(p, b / 8) >> (b % 8)) & ((1 << w) - 1)) as u32
}

fn bits_len(len: usize, w: u32) -> usize {
    (len * w as usize).div_ceil(8) + 8
}

fn put_bits(out: &mut [u8], v: impl Iterator<Item = u32>, w: u32) {
    if w == 0 {
        return;
    }
    for (i, x) in v.enumerate() {
        let b = i * w as usize;
        let o: &mut [u8; 8] = (&mut out[b / 8..][..8]).try_into().unwrap();
        *o = (u64::from_le_bytes(*o) | (x as u64) << (b % 8)).to_le_bytes();
    }
}

fn put_bits_par(out: &mut [u8], v: &[u32], w: u32) {
    if w == 0 || v.is_empty() {
        return;
    }
    const ITEMS: usize = 64 * 256;
    let chunk_bytes = (ITEMS * w as usize) / 8;
    let total = bits_len(v.len(), w);
    out[..total].par_chunks_mut(chunk_bytes).zip(v.par_chunks(ITEMS)).for_each(|(dst, src)| {
        let mut acc = 0u64;
        let mut bits = 0u32;
        let mut at = 0usize;
        for &x in src {
            acc |= (x as u64) << bits;
            bits += w;
            if bits >= 64 {
                dst[at..at + 8].copy_from_slice(&acc.to_le_bytes());
                at += 8;
                bits -= 64;
                acc = if bits == 0 { 0 } else { (x as u64) >> (w - bits) };
            }
        }
        if bits > 0 {
            dst[at..at + 8].copy_from_slice(&acc.to_le_bytes());
        }
    });
}

/// Write 4-bit values into zeroed `out` in parallel.
fn put_nibbles_par(out: &mut [u8], v: &[u8]) {
    if v.is_empty() {
        return;
    }
    const ITEMS: usize = 64 * 512;
    let chunk_bytes = ITEMS / 2;
    let total = bits_len(v.len(), 4);
    out[..total].par_chunks_mut(chunk_bytes).zip(v.par_chunks(ITEMS)).for_each(|(dst, src)| {
        let pairs = src.len() / 2;
        for j in 0..pairs {
            dst[j] = (src[j * 2] & 0xf) | ((src[j * 2 + 1] & 0xf) << 4);
        }
        if src.len() & 1 != 0 {
            dst[pairs] = src[pairs * 2] & 0xf;
        }
    });
}

/// Values in runs of 64, each run as its minimum plus every value's excess
/// over it in `Bits` as wide as the largest needs: a run of width w takes
/// w words. In front, per run, its minimum and first word (u32s), and one
/// more pair whose word ends the last run.
#[derive(Clone, Copy)]
pub struct Runs<'a>(&'a [u8]);

impl Runs<'_> {
    #[inline(always)]
    pub fn get(self, i: usize) -> u32 {
        let (lo, s, w) = self.run(i / 64);
        lo + read(self.0, s * 64 + i % 64 * w as usize, w)
    }

    /// Run `r`'s minimum.
    fn min(self, r: usize) -> u32 {
        word(self.0, r * 8) as u32
    }

    /// Run `r`'s minimum, first word and width.
    #[inline(always)]
    fn run(self, r: usize) -> (u32, usize, u32) {
        let (h, next) = (word(self.0, r * 8), word(self.0, r * 8 + 8));
        (h as u32, (h >> 32) as usize, ((next >> 32) - (h >> 32)) as u32)
    }
}

/// Each run's minimum and width (see `Runs`).
fn run_shapes(v: &[u32]) -> Vec<(u32, u32)> {
    let shape = |c: &[u32]| c.iter().fold((u32::MAX, 0), |(lo, hi), &x| (lo.min(x), hi.max(x)));
    if v.len() < 4096 {
        return v.chunks(64).map(shape).map(|(lo, hi)| (lo, u32::BITS - (hi - lo).leading_zeros())).collect();
    }
    v.par_chunks(64).map(shape).map(|(lo, hi)| (lo, u32::BITS - (hi - lo).leading_zeros())).collect()
}

/// Write `v` into zeroed `out` as `Runs` of these `run_shapes`.
fn put_runs_par(out: &mut [u8], v: &[u32], shapes: &[(u32, u32)]) {
    let hdr_words = shapes.len() + 1;
    let mut offs = Vec::with_capacity(shapes.len() + 1);
    let mut at = hdr_words;
    for &(lo, w) in shapes {
        offs.push((lo, w, at));
        at += w as usize;
    }
    out[shapes.len() * 8 + 4..][..4].copy_from_slice(&(at as u32).to_le_bytes());
    let (hdr, body) = out.split_at_mut(hdr_words * 8);
    if shapes.len() < 256 {
        for (r, (c, &(lo, w, pos))) in v.chunks(64).zip(&offs).enumerate() {
            hdr[r * 8..][..8].copy_from_slice(&(lo as u64 | (pos as u64) << 32).to_le_bytes());
            put_bits(&mut body[(pos - hdr_words) * 8..], c.iter().map(|&x| x - lo), w);
        }
        return;
    }
    const RUNS_CHUNK: usize = 256;
    let mut work: Vec<(usize, usize, &mut [u8], &mut [u8])> = Vec::new();
    let mut rem_hdr = &mut hdr[..shapes.len() * 8];
    let mut rem_body = body;
    let mut cur_word = hdr_words;
    let mut r = 0;
    while r < shapes.len() {
        let end_r = (r + RUNS_CHUNK).min(shapes.len());
        let end_word = if end_r < shapes.len() { offs[end_r].2 } else { at };
        let (h_mine, h_tail) = rem_hdr.split_at_mut((end_r - r) * 8);
        let (b_mine, b_tail) = rem_body.split_at_mut((end_word - cur_word) * 8);
        work.push((r, end_r, h_mine, b_mine));
        rem_hdr = h_tail;
        rem_body = b_tail;
        cur_word = end_word;
        r = end_r;
    }
    work.into_par_iter().for_each(|(a, b, h_dst, b_dst)| {
        let base_word = offs[a].2;
        for r in a..b {
            let (lo, w, pos) = offs[r];
            h_dst[(r - a) * 8..][..8].copy_from_slice(&(lo as u64 | (pos as u64) << 32).to_le_bytes());
            if w == 0 {
                continue;
            }
            let c = &v[r * 64..(r * 64 + 64).min(v.len())];
            let dst = &mut b_dst[(pos - base_word) * 8..];
            let mut acc = 0u64;
            let mut bits = 0u32;
            let mut at = 0usize;
            for &x in c {
                let d = (x - lo) as u64;
                acc |= d << bits;
                bits += w;
                if bits >= 64 {
                    dst[at..at + 8].copy_from_slice(&acc.to_le_bytes());
                    at += 8;
                    bits -= 64;
                    acc = if bits == 0 { 0 } else { d >> (w - bits) };
                }
            }
            if bits > 0 {
                dst[at..at + 8].copy_from_slice(&acc.to_le_bytes());
            }
        }
    });
}

/// Entries per `Zone`.
pub const ZONE: usize = 1024;

/// A run of ZONE entries at a glance: entries matching a size, mtime or
/// kind filter cluster (a folder's big files, the recently modified), so
/// a pass over every entry skips most runs whole.
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Zone {
    /// Largest `size_raw` (its encoding keeps order).
    pub max_size: u32,
    pub min_mtime: u32,
    pub max_mtime: u32,
    /// Bit `kind & 3` for every kind present.
    pub kinds: u32,
}

pub(crate) fn zones(kind: &[u8], size: &[u32], mtime: &[u32]) -> Vec<Zone> {
    (0..kind.len().div_ceil(ZONE))
        .into_par_iter()
        .map(|z| {
            let r = z * ZONE..((z + 1) * ZONE).min(kind.len());
            Zone {
                max_size: size[r.clone()].iter().copied().max().unwrap_or(0),
                min_mtime: mtime[r.clone()].iter().copied().min().unwrap_or(0),
                max_mtime: mtime[r.clone()].iter().copied().max().unwrap_or(0),
                kinds: kind[r].iter().fold(0, |m, &k| m | 1 << (k & 3)),
            }
        })
        .collect()
}

#[inline]
fn fast_hash(bytes: &[u8]) -> u64 {
    let mut h = (bytes.len() as u64).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
    let (chunks, rem) = bytes.as_chunks::<8>();
    for &c in chunks {
        let w = u64::from_le_bytes(c);
        h = (h.rotate_left(5) ^ w).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
    }
    if !rem.is_empty() {
        let mut w = [0u8; 8];
        w[..rem.len()].copy_from_slice(rem);
        h = (h.rotate_left(5) ^ u64::from_le_bytes(w)).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
    }
    h ^ (h >> 33)
}

/// Sizes in 4 bytes: exact below 2 GiB, 2 MiB granularity above.
pub fn enc_size(s: u64) -> u32 {
    if s < 1 << 31 { s as u32 } else { (1 << 31) | (s >> 21).min((1 << 31) - 1) as u32 }
}

pub fn dec_size(v: u32) -> u64 {
    if v & (1 << 31) == 0 { v as u64 } else { ((v & !(1 << 31)) as u64) << 21 }
}

/// FxHash: interning 7.5M names wants a hasher cheaper than SipHash.
#[derive(Clone, Copy, Default)]
pub struct Fx;
pub struct FxH(u64);
impl std::hash::BuildHasher for Fx {
    type Hasher = FxH;
    fn build_hasher(&self) -> FxH {
        FxH(0)
    }
}
impl std::hash::Hasher for FxH {
    fn write(&mut self, bytes: &[u8]) {
        for c in bytes.chunks(8) {
            let mut w = [0u8; 8];
            w[..c.len()].copy_from_slice(c);
            self.0 = (self.0.rotate_left(5) ^ u64::from_le_bytes(w)).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
        }
    }
    fn finish(&self) -> u64 {
        self.0
    }
}

/// Which character classes a name contains. A query token can only match a
/// name whose mask is a superset of the token's mask, which rejects most of
/// the disk with one AND per entry.
pub fn char_mask(s: &[u8]) -> u64 {
    s.iter().fold(0, |m, &b| m | char_bit(b))
}

/// A name's mask: `char_mask`, plus in the spare high bits a hash of the
/// first byte of the name (past a leading dot) and of each space-separated
/// word: where a typo match may start (`query::typo_score`), so a search
/// rejects every other name without reading it.
pub fn name_mask(s: &[u8]) -> u64 {
    let off = (s.len() > 1 && s[0] == b'.') as usize;
    let starts = s.get(off).into_iter().chain(s.windows(2).filter(|w| w[0] == b' ').map(|w| &w[1]));
    starts.fold(char_mask(s), |m, &b| m | start_bit(b))
}

/// The `name_mask` bit for a word starting with `b` (bits 41..64).
#[inline]
pub fn start_bit(b: u8) -> u64 {
    1 << (CLASSES + start_hash(b))
}

#[inline]
pub fn start_hash(b: u8) -> usize {
    (b.to_ascii_lowercase() % 23) as usize
}

/// Char classes (`char_bit`).
pub const CLASSES: usize = 41;
/// Name bitmaps, per char class: names with that class in their first half
/// (`BM_FIRST + class`), in their second half (`BM_SECOND + class`). A
/// query's chars must appear in order, so a name can only match if some
/// prefix of the query fits its first half and the rest its second half.
pub const BM_FIRST: usize = 0;
pub const BM_SECOND: usize = CLASSES;
/// Names with a word starting with a letter of this `start_bit` hash.
pub const BM_START: usize = 2 * CLASSES;
/// Names starting with a dot; names ending in ".app".
pub const BM_DOT: usize = BM_START + 23;
pub const BM_APP: usize = BM_DOT + 1;
/// Names with this char class at least twice: a token with a class twice
/// can only match those (with a typo, it may lose one).
pub const BM_DOUBLE: usize = BM_APP + 1;
pub const NBITMAPS: usize = BM_DOUBLE + CLASSES;

/// The bitmaps (see `BM_FIRST` and on) a name is in.
fn name_bitmaps(s: &[u8]) -> impl Iterator<Item = usize> {
    let (a, b) = s.split_at(s.len() / 2);
    let class = |m: u64, base: usize| (0..CLASSES).filter(move |c| m & (1 << c) != 0).map(move |c| base + c);
    let starts = name_mask(s) >> CLASSES;
    class(char_mask(a), BM_FIRST)
        .chain(class(char_mask(b), BM_SECOND))
        .chain((0..23).filter(move |h| starts & (1 << h) != 0).map(|h| BM_START + h))
        .chain(s.first().is_some_and(|&c| c == b'.').then_some(BM_DOT))
        .chain(s.ends_with(b".app").then_some(BM_APP))
        .chain(class(doubled(s), BM_DOUBLE))
}

/// The char classes `s` has at least twice.
pub fn doubled(s: &[u8]) -> u64 {
    let (mut once, mut twice) = (0, 0);
    for &b in s {
        twice |= once & char_bit(b);
        once |= char_bit(b);
    }
    twice
}

#[inline]
pub fn char_bit(b: u8) -> u64 {
    match b {
        b'a'..=b'z' => 1 << (b - b'a'),
        b'A'..=b'Z' => 1 << (b - b'A'),
        b'0'..=b'9' => 1 << (26 + b - b'0'),
        b'.' => 1 << 36,
        b'-' | b'_' => 1 << 37,
        b' ' => 1 << 38,
        0x80.. => 1 << 39,
        _ => 1 << 40,
    }
}

#[rustfmt::skip]
const BUNDLE_EXTS: &[&[u8]] = &[
    b".framework", b".bundle", b".plugin", b".appex", b".kext", b".xpc", b".lproj", b".xcassets", b".photoslibrary",
    b".musiclibrary", b".tvlibrary", b".imovielibrary", b".dSYM", b".xcarchive", b".sdk", b".platform",
];

/// How much a directory's name moves everything under it in ranking.
fn prior_adjust(name: &[u8], depth: u8) -> i32 {
    if depth == 1 {
        return match name {
            b"Users" => 0,
            b"Applications" => 10,
            b"Volumes" => -10,
            b"Library" => -25,
            b"System" => -40,
            b"opt" => -25,
            _ => -35,
        };
    }
    if name == b"Applications" {
        return 30;
    }
    if name.ends_with(b".app") {
        return -25;
    }
    if BUNDLE_EXTS.iter().any(|x| name.len() > x.len() && name[name.len() - x.len()..].eq_ignore_ascii_case(x)) {
        return -20;
    }
    if name.first() == Some(&b'.') {
        return -25;
    }
    match name {
        b"Library" => -20,
        b"Caches" | b"caches" | b"cache" | b"Cache" | b"Logs" | b"DerivedData" | b"CoreSimulator" => -20,
        b"node_modules" | b"__pycache__" | b"site-packages" | b"Pods" | b"venv" | b"bower_components" => -30,
        b"target" | b"build" | b"dist" | b"out" | b"vendor" | b"deps" | b"tmp" | b"temp" => -12,
        b"folders" | b"Containers" | b"Group Containers" => -10,
        b"Application Support" => -5,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::walk::RawEnt;

    /// A path 300 folders deep keeps its top folders.
    #[test]
    fn deep_path() {
        let ent = |kind, child| RawEnt { name_off: 0, name_len: 1, kind, size: 0, mtime: 0, child };
        let ls = (0..=300).map(|i| Listing { id: i, names: b"d".to_vec(), ents: vec![if i < 300 { ent(KIND_DIR, i + 1) } else { ent(0, NONE) }] });
        let idx = Index::build(ls.collect(), 0, 0, b"/h");
        let mut p = Vec::new();
        idx.path(idx.n - 1, &mut p);
        assert_eq!(p, b"/d".repeat(301));
    }

    #[test]
    fn unpack_into_matches_unpack() {
        let cases: &[&[u8]] = &[
            b"plain.txt",
            b"0123456789abcdef",
            b"0123456789abcdefa",
            b"0123456789ABCDEF0123456789ABCDEF",
            b"prefix-deadbeef0123456789abcdef01234567-suffix.log",
            b"01234567-89ab-cdef-0123-456789abcdef",
            b"chunk_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.bin",
        ];
        let mut packed = Vec::new();
        let mut reuse = Vec::new();
        for &raw in cases {
            packed.clear();
            let is_packed = pack_name(raw, &mut packed);
            if is_packed {
                let expected = unpack(&packed[1..]);
                assert_eq!(&*expected, raw);
                let len = unpack_into(&packed[1..], &mut reuse);
                assert_eq!(&reuse[..len], raw);
            } else {
                assert!(raw.len() < HEX_RUN || raw.windows(HEX_RUN).all(|w| !w.iter().all(|b| b.is_ascii_hexdigit())));
            }
        }
    }

    #[test]
    fn holding_lazy_counts_and_parallel_build() {
        let mut ls = Vec::new();
        let mut root_names = Vec::new();
        let mut root_ents = Vec::new();
        let push_ent = |names: &mut Vec<u8>, ents: &mut Vec<RawEnt>, nm: &[u8], kind: u8, mtime: u32, child: u32| {
            let off = names.len() as u32;
            names.extend_from_slice(nm);
            ents.push(RawEnt { name_off: off, name_len: nm.len() as u16, kind, size: 42, mtime, child });
        };
        // /home (id 1), /node_modules (id 2), /Applications (id 3)
        push_ent(&mut root_names, &mut root_ents, b"home", KIND_DIR, 100, 1);
        push_ent(&mut root_names, &mut root_ents, b"node_modules", KIND_DIR, 200, 2);
        push_ent(&mut root_names, &mut root_ents, b"Applications", KIND_DIR, 300, 3);
        ls.push(Listing { id: 0, names: root_names, ents: root_ents });

        for (dir_id, extra_mtime) in [(1u32, 1_700_000_000u32), (2, 1_600_000_000), (3, 1_650_000_000)] {
            let mut names = Vec::new();
            let mut ents = Vec::new();
            push_ent(&mut names, &mut ents, b"shared.txt", KIND_FILE, extra_mtime, NONE);
            push_ent(&mut names, &mut ents, b".env", KIND_FILE, extra_mtime, NONE);
            push_ent(&mut names, &mut ents, b"0123456789abcdef0123456789abcdef.dat", KIND_FILE, extra_mtime, NONE);
            for i in 0..40u32 {
                let nm = format!("item_{dir_id}_{i:02}.rs");
                push_ent(&mut names, &mut ents, nm.as_bytes(), KIND_FILE, 1000 + i, NONE);
            }
            ls.push(Listing { id: dir_id, names, ents });
        }
        let idx = Index::build(ls, 7, 123, b"/home");

        // holding() matches only KIND_FILE entries and returns parent paths.
        let mut paths = idx.holding(b"shared.txt");
        paths.sort();
        assert_eq!(paths, vec![b"/Applications".to_vec(), b"/home".to_vec(), b"/node_modules".to_vec()]);
        let mut dot_paths = idx.holding(b".env");
        dot_paths.sort();
        assert_eq!(dot_paths, vec![b"/Applications".to_vec(), b"/home".to_vec(), b"/node_modules".to_vec()]);
        assert!(idx.holding(b"home").is_empty());
        assert!(idx.holding(b"missing.txt").is_empty());

        // Lazy class_count / double_count and aggregate accessors match raw bitmap popcounts.
        for c in 0..CLASSES {
            let expected: u32 = idx.bitmap(BM_FIRST + c).iter().zip(idx.bitmap(BM_SECOND + c)).map(|(a, b)| (a | b).count_ones()).sum();
            assert_eq!(idx.class_count(c), expected);
            assert_eq!(idx.class_counts()[c], expected);
            let expected_dbl: u32 = idx.bitmap(BM_DOUBLE + c).iter().map(|w| w.count_ones()).sum();
            assert_eq!(idx.double_count(c), expected_dbl);
            assert_eq!(idx.double_counts()[c], expected_dbl);
        }

        // max_mtime, name_prior, and by_key invariants.
        assert_eq!(idx.max_mtime(), 1_700_000_000);
        // Duplicate name entries must be ordered by descending parent prior, then ascending entry id.
        let shared_id = (0..idx.u as u32).find(|&k| &*idx.uname(k) == b"shared.txt").unwrap();
        let ents: Vec<u32> = idx.ents(shared_id).collect();
        assert_eq!(ents.len(), 3);
        let priors: Vec<i8> = ents.iter().map(|&e| idx.dir_prior()[idx.parent(e as usize) as usize]).collect();
        assert!(priors.windows(2).all(|w| w[0] >= w[1]));
        assert_eq!(idx.name_prior()[shared_id as usize], priors[0]);

        // by_key counting sort keeps descending order of key.
        let bk = idx.by_key();
        assert!(bk.list.windows(2).all(|w| w[0].0 >= w[1].0));
    }

    #[test]
    fn parallel_build_crosses_chunk_thresholds() {
        let mut ls = Vec::new();
        let push = |names: &mut Vec<u8>, ents: &mut Vec<RawEnt>, nm: &[u8], kind: u8, size: u64, mtime: u32, child: u32| {
            let off = names.len() as u32;
            names.extend_from_slice(nm);
            ents.push(RawEnt { name_off: off, name_len: nm.len() as u16, kind, size, mtime, child });
        };
        let mut rn = Vec::new();
        let mut re = Vec::new();
        push(&mut rn, &mut re, b"home", KIND_DIR, 0, 100, 1);
        push(&mut rn, &mut re, b"node_modules", KIND_DIR, 0, 100, 2);
        push(&mut rn, &mut re, b"Applications", KIND_DIR, 0, 100, 3);
        ls.push(Listing { id: 0, names: rn, ents: re });

        // 3 dirs x 6,000 files = 18,000 entries (> 16,384 for put_bits_par / put_runs_par,
        // > 4,096 unique names for PACK_CHUNK / SORT_CHUNK / run_shapes).
        for (dir_id, base_mtime) in [(1u32, 1_700_000_000u32), (2, 1_600_000_000), (3, 1_650_000_000)] {
            let mut names = Vec::new();
            let mut ents = Vec::new();
            for i in 0..6_000u32 {
                let nm = if i % 50 == 0 {
                    format!("deadbeef0123456789abcdef{:08x}.dat", i)
                } else if i < 2_000 {
                    format!("dup_{i:04}.rs")
                } else {
                    format!("uniq_{dir_id}_{i:04}.txt")
                };
                let kind = if i % 17 == 0 { crate::walk::KIND_LINK } else { KIND_FILE };
                push(&mut names, &mut ents, nm.as_bytes(), kind, (i as u64) * 16, base_mtime + i, NONE);
            }
            ls.push(Listing { id: dir_id, names, ents });
        }
        let idx = Index::build(ls, 99, 1_700_006_000, b"/home");
        assert_eq!(idx.n, 1 + 3 + 18_000);
        assert!(idx.u > 12_000);
        assert_eq!(idx.max_mtime(), 1_700_005_999);
        // Spot-check packed hex name, multi-dir dup sorting by prior, and lookup roundtrip.
        let mut p = Vec::new();
        for probe in [
            b"/home/dup_0005.rs".as_slice(),
            b"/node_modules/dup_0005.rs",
            b"/Applications/deadbeef0123456789abcdef00000032.dat",
            b"/home/uniq_1_5999.txt",
        ] {
            let e = idx.lookup(probe).unwrap();
            idx.path(e as usize, &mut p);
            assert_eq!(p.as_slice(), probe);
        }
        let dup_id = idx.ent_name(idx.lookup(b"/home/dup_0005.rs").unwrap() as usize);
        let priors: Vec<i8> = idx.ents(dup_id).map(|e| idx.dir_prior()[idx.parent(e as usize) as usize]).collect();
        assert_eq!(priors.len(), 3);
        assert!(priors.windows(2).all(|w| w[0] >= w[1]));
        assert_eq!(idx.name_prior()[dup_id as usize], priors[0]);

        // Verify put_nibbles_par matches put_bits across odd lengths and chunk boundaries.
        let vals: Vec<u8> = (0..40_003).map(|i| (i % 16) as u8).collect();
        let mut a = vec![0u8; bits_len(vals.len(), 4)];
        let mut b = vec![0u8; bits_len(vals.len(), 4)];
        put_nibbles_par(&mut a, &vals);
        put_bits(&mut b, vals.iter().map(|&x| x as u32), 4);
        assert_eq!(a, b);
    }
}
